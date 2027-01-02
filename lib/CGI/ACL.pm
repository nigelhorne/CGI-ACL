package CGI::ACL;

# Author Nigel Horne: njh@nigelhorne.com
# Copyright (C) 2017-2026, Nigel Horne
#
# Usage is subject to licence terms.

use 5.016;    # Object::Configure requires Perl 5.16
use strict;
use warnings;
use Carp ();
use Net::CIDR;
use Net::DNS ();
use Object::Configure;
use Params::Get;
use Readonly;
use Regexp::Common qw(net);
use Scalar::Util qw(blessed);
use overload ();
use Socket qw(AF_INET SOCK_STREAM inet_aton inet_ntoa);

# After the imports, so that none of them can be called as a method of this class
use namespace::clean;

use Sub::Protected;

# ── Compile-time constants ─────────────────────────────────────────────────────

# Default for the dns_timeout argument: the most seconds a client is kept
# waiting for the cloud check.  Cloud providers' name servers answer quickly, so
# an address which takes longer than this is very unlikely to be one of theirs.
Readonly my $DNS_TIMEOUT  => 2;
Readonly my $MAX_DNS_TIMEOUT => 3600;

# Seconds to cache a cloud-lookup result per IP in the per-object cache.
# Matches a typical short DNS TTL; balances freshness against resolver load.
Readonly my $CLOUD_CACHE_TTL => 300;

# Sentinel value stored in deny_countries to mean "deny every country".
Readonly my $WILDCARD     => q{*};

# Fallback client address when REMOTE_ADDR is absent (e.g. CLI or unit tests).
Readonly my $DEFAULT_ADDR => '127.0.0.1';

# The arguments new() understands: its own, and those of Object::Configure.
# Anything else is probably a mistyped restriction.
Readonly my %KNOWN_ARGUMENTS => map { $_ => 1 } qw(
	allowed_ips deny_countries allow_countries deny_cloud dns_timeout
	cache carp_on_warn config_dirs config_file config_path croak_on_error
	env_prefix level logger syslog
);

# Compiled regex for IP ranges that can never belong to a cloud provider:
# IPv4 loopback, RFC 1918 private blocks, link-local, and their IPv6 equivalents.
# Used by _is_cloud_host() to skip DNS entirely for these addresses.
Readonly my $PRIVATE_IP_RE => qr{
	^(?:
		127\.                               | # IPv4 loopback (127.0.0.0/8)
		10\.                                | # RFC 1918 class A (10.0.0.0/8)
		192\.168\.                          | # RFC 1918 class C (192.168.0.0/16)
		172\.(?:1[6-9]|2[0-9]|3[01])\.     | # RFC 1918 class B (172.16.0.0/12)
		169\.254\.                            # IPv4 link-local (169.254.0.0/16)
	)
	| ^::1$                                     # IPv6 loopback
	| ^f[cd][0-9a-f]{2}:                        # IPv6 unique local (fc00::/7)
	| ^fe[89ab][0-9a-f]:                        # IPv6 link-local (fe80::/10)
}xi;

# Compiled regexes that identify cloud-provider reverse-DNS hostnames.
# _is_cloud_host() iterates this list; to add a provider, append a qr// here.
Readonly my @CLOUD_PATTERNS => (
	qr/\.compute(?:-\d+)?\.amazonaws\.com$/i,   # AWS EC2
	qr/\.bc\.googleusercontent\.com$/i,          # Google Cloud Compute
	qr/\.cloudapp\.net$/i,                       # Microsoft Azure
	qr/\.azure\.com$/i,                          # Microsoft Azure (general)
	qr/(?:\A|\.)digitalocean(?:spaces)?\.com$/i,   # DigitalOcean
	qr/\.members\.linode\.com$/i,               # Linode / Akamai
	qr/(?:\A|\.)hetzner\.(?:cloud|com|de)$/i,   # Hetzner Cloud
	qr/(?:\A|\.)your-server\.de$/i,            # Hetzner (legacy dedicated)
	qr/\.ovh\.net$/i,                           # OVH Cloud
	qr/^ip-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\.eu$/i,   # OVH European IP range
);

=encoding utf-8

=for stopwords ACL allowlist DigitalOcean FastCGI GeoIP Hetzner lingua memoised
misattributed OVH PSEUDOCODE rDNS uncached VPN VPS ip

=head1 NAME

CGI::ACL - Decide whether to allow a client to run a CGI script

=head1 VERSION

Version 0.11

=cut

our $VERSION = '0.11';

=head1 SYNOPSIS

CGI::ACL controls who can run your CGI script.  You build a set of rules
and then call C<all_denied()> on every request.  If it returns C<1>,
send an error response or redirect; if it returns C<0>, allow the request.

Rules can be stacked in any order using method chaining.  An unrestricted
object (no rules added) allows everything.

=head2 Block all cloud-hosted visitors

The simplest use case -- no country list or lingua object needed.

    use CGI::ACL;

    my $acl = CGI::ACL->new()->deny_cloud();

    if ($acl->all_denied()) {
        print "Content-Type: text/plain\n\n";
        print "Automated cloud traffic is not permitted.\n";
        exit;
    }

=head2 Allow only specific IP addresses or CIDR ranges

Localhost is NOT automatically allowed once any restriction is set.
Add it explicitly if your script is called from the same machine.

    use CGI::ACL;

    my $acl = CGI::ACL->new()
        ->allow_ip('127.0.0.1')        # local machine
        ->allow_ip('203.0.113.0/24')   # office CIDR block
        ->allow_ip('2001:db8::1');     # single IPv6 address

    if ($acl->all_denied()) {
        print "Content-Type: text/plain\n\n";
        print "Your IP address is not on the allow list.\n";
        exit;
    }

=head2 Block visitors from specific countries

Deny mode: allow everyone except the listed countries.

    use CGI::Lingua;
    use CGI::ACL;

    my $lingua = CGI::Lingua->new(supported => ['en']);

    my $acl = CGI::ACL->new()
        ->deny_country('CN')
        ->deny_country(country => ['RU', 'KP']);

    if ($acl->all_denied(lingua => $lingua)) {
        print "Content-Type: text/plain\n\n";
        print "Access from your country is not permitted.\n";
        exit;
    }

=head2 Allow only specific countries (allowlist)

Default-deny mode: block everyone except the listed countries.
Use C<deny_all_countries()> to turn on default-deny, then list
each permitted country with C<allow_country()>.

    use CGI::Lingua;
    use CGI::ACL;

    my $lingua = CGI::Lingua->new(supported => ['en', 'de', 'fr']);

    my $acl = CGI::ACL->new()
        ->deny_all_countries()
        ->allow_country('GB')
        ->allow_country('US')
        ->allow_country('DE');

    if ($acl->all_denied(lingua => $lingua)) {
        print "Content-Type: text/plain\n\n";
        print "This service is available in GB, US, and DE only.\n";
        exit;
    }

=head2 Production-grade: IP allowlist + country allowlist + cloud block

Combine all three rule types.  Rules are evaluated in this fixed order:
cloud check, IP check, country check.

    use CGI::Lingua;
    use CGI::ACL;

    my $lingua = CGI::Lingua->new(supported => ['en']);

    my $acl = CGI::ACL->new()
        ->deny_cloud()                  # block AWS, GCP, Azure, etc.
        ->allow_ip('127.0.0.1')         # always allow localhost
        ->allow_ip('198.51.100.0/24')   # corporate network
        ->deny_all_countries()          # default-deny all countries...
        ->allow_country('GB')           # ...except UK
        ->allow_country('US');          # ...and US

    if ($acl->all_denied(lingua => $lingua)) {
        print "Content-Type: text/plain\n\n";
        print "Access denied.\n";
        exit;
    }

=head2 Sharing a base ACL across routes with cloning

Call C<new()> on an existing object to get an independent copy.
Changing the copy does not affect the original.

    use CGI::ACL;

    # Shared base: block cloud for all routes
    my $base_acl = CGI::ACL->new()->deny_cloud();

    # Admin route: additionally restrict to a single IP
    my $admin_acl = $base_acl->new()->allow_ip('198.51.100.1');

    if ($admin_acl->all_denied()) {
        print "Content-Type: text/plain\n\n";
        print "Admin access denied.\n";
        exit;
    }

The module optionally integrates with L<CGI::Lingua> for country detection.
Runtime configuration is supported via L<Object::Configure>.

=head1 COMMON PITFALLS

The following mistakes are easy to make.  Read this section before filing
a bug report.

=head2 allow_country alone has no effect

C<allow_country()> only restricts access when default-deny mode is active.
Default-deny mode is activated by C<deny_country('*')> or
C<deny_all_countries()>.  Without it, C<allow_country()> is silently
ignored and everyone is still allowed.

    # WRONG -- this allows everyone; allow_country is ignored
    my $acl = CGI::ACL->new()->allow_country('US');

    # RIGHT -- deny all countries first, then add permitted ones
    my $acl = CGI::ACL->new()->deny_all_countries()->allow_country('US');

=head2 deny_cloud overrides allow_ip

Cloud detection has the highest priority.  An IP address that is listed
in C<allow_ip()> is still blocked if its reverse DNS resolves to a cloud
provider hostname.  This is intentional: cloud IPs can be reassigned, so
the rDNS check is more reliable than the IP address alone.

    # This STILL blocks the IP if it is a cloud host
    my $acl = CGI::ACL->new()
        ->deny_cloud()
        ->allow_ip('198.51.100.5');   # blocked if rDNS says EC2

=head2 Localhost is not automatically allowed

Once any restriction is set, C<127.0.0.1> is subject to the same rules
as any other address.  If you need to allow local access (for example,
a health-check endpoint), add it explicitly.

    my $acl = CGI::ACL->new()
        ->allow_ip('127.0.0.1')   # must be explicit
        ->deny_all_countries()
        ->allow_country('US');

=head2 Forgetting the lingua argument

When country restrictions are active and C<all_denied()> is called without
a C<lingua> argument, the module emits a C<carp> warning and denies the
request.  Always pass a C<CGI::Lingua> object when country rules are in use.

    # WRONG -- will carp and deny every request
    my $acl = CGI::ACL->new()->deny_all_countries()->allow_country('US');
    $acl->all_denied();

    # RIGHT
    my $lingua = CGI::Lingua->new(supported => ['en']);
    $acl->all_denied(lingua => $lingua);

=head2 VPN and proxy users bypass IP and country checks

A visitor who connects through a VPN, Tor exit node, or anonymous proxy
will appear to come from the proxy's IP address and country, not their
own.  CGI::ACL has no way to detect this.  Cloud blocking provides some
mitigation for VPS-based proxies.

=head2 Country codes are case-insensitive but stored lowercase

C<deny_country('BR')> and C<deny_country('br')> are equivalent.  All
country codes are stored in lowercase.  C<CGI::Lingua::country()> may
return either case; C<all_denied()> normalises it with C<lc()> before
comparing.

=head2 The DNS result cache is not shared between CGI requests

In traditional CGI (one process per request), the per-object DNS cache
is destroyed at the end of every request.  The cache is only useful in
persistent-process setups such as FastCGI, mod_perl, or Plack servers,
where the same C<CGI::ACL> object survives across many requests.

=head1 SUBROUTINES/METHODS

=head2 new

Creates and returns a new CGI::ACL object.

When called on an existing object it returns a deep clone of that object,
optionally overriding public fields with the supplied arguments.  The public
data hashes (C<allowed_ips>, C<deny_countries>, C<allow_countries>) are
copied so that mutations to the clone do not affect the original.
Derived/private keys (C<_cidrlist>, C<_cloud_cache>) are always cleared;
they are rebuilt from the cloned public state on the next C<all_denied()>
call.

B<Security note:> private C<_*> keys are stripped from all constructor
arguments, including those supplied via environment variables or a config
file.  Accepting C<_cloud_cache> entries from outside the process would
allow an attacker with environment-variable access to pre-seed the DNS
result cache and bypass C<deny_cloud()> for specific IP addresses.

C<dns_timeout> is the number of whole seconds that the cloud check waits for
the DNS before treating the client as a non-cloud host.  It may be from 1 to
3600; the default, also used for any other value, is 2.
A timeout or other DNS failure is not cached, so the next call for that client looks it up again.

Constructor arguments may also be supplied via environment variables of the
form C<CGI__ACL__E<lt>fieldE<gt>> or via a config file; see L<Object::Configure>
for details.

=head3 ARGUMENTS

All optional: C<allowed_ips>, C<deny_countries> and C<allow_countries>
(hash references keyed by address or lower-case country code), C<deny_cloud>
and C<dns_timeout>.  They may be given as a list of pairs or as a hash
reference.

Each of the three lists may also be an array reference, or a string with the
values separated by commas or spaces, which is the only form an environment
variable can take.  Addresses are checked as by C<allow_ip()>, whichever form
they are given in, and country codes are converted to lower case.

Any other argument is ignored with a warning, since it is probably a mistyped
restriction.  The settings of L<Object::Configure>, such as C<config_file> and
C<logger>, are accepted.

=head3 RETURNS

A new object, or C<undef> if C<new> was called as a plain function.

=head3 SIDE EFFECTS

May read configuration files and C<CGI__ACL__*> environment variables
(see L<Object::Configure>).

=head3 EXAMPLE

    # No restrictions (allow all by default)
    my $acl = CGI::ACL->new();

    # Pre-seeded allow list
    my $acl = CGI::ACL->new(allowed_ips => { '127.0.0.1' => 1 });

    # Clone an existing ACL and add a restriction
    my $acl2 = $acl->new(deny_cloud => 1);

=head3 API SPECIFICATION

=head4 Input

    # Compatible with Params::Validate::Strict:
    {
        allowed_ips     => { type => [ 'hashref', 'arrayref', 'string' ], optional => 1 },
        deny_countries  => { type => [ 'hashref', 'arrayref', 'string' ], optional => 1 },
        allow_countries => { type => [ 'hashref', 'arrayref', 'string' ], optional => 1 },
        deny_cloud      => { type => 'boolean',  optional => 1 },
        dns_timeout     => { type => 'integer',  optional => 1, min => 1, max => 3600 },
    }

=head4 Output

    # Compatible with Return::Set:
    { type => 'object', isa => 'CGI::ACL' }
    # or undef when called as CGI::ACL::new() instead of CGI::ACL->new()

=head3 MESSAGES

=over 4

=item C<< CGI::ACL: use ->new() not ::new() to instantiate >>

B<Severity:> carp (warning).
B<Cause:> C<CGI::ACL::new(...)> was called as a plain function instead of
as a class method.
B<Action:> Change the call to C<< CGI::ACL->new(...) >>.

=item C<< CGI::ACL: Object::Configure returned no settings >>

B<Severity:> croak (fatal).
B<Cause:> L<Object::Configure> did not return a hash, so the restrictions
which were asked for cannot be known.
B<Action:> Check the installation of L<Object::Configure>.

=item C<< CGI::ACL: <field> must be a string, an array or a hash reference >>

B<Severity:> croak (fatal).
B<Cause:> C<allowed_ips>, C<deny_countries> or C<allow_countries> was given
some other kind of value, such as a code reference.
B<Action:> Give a list, as described in ARGUMENTS.

=item C<< CGI::ACL: unknown argument(s): <names> >>

B<Severity:> carp (warning).
B<Cause:> C<new()> was given an argument which it does not understand, for
example C<deny_clouds>.
B<Action:> Correct the name.

=item C<< allow_ip: 'X' is not a valid IP address or CIDR block >>

B<Severity:> carp (warning).
B<Cause:> C<allowed_ips> holds something which is not an address.  It is not
stored.
B<Action:> See L</allow_ip>.

=item C<Usage: deny_country($country)> or C<Usage: allow_country($country)>

B<Severity:> carp (warning).
B<Cause:> A list of countries holds something which is not a country code, such
as a reference.
B<Action:> Give country codes.

=item C<Usage: ...>

B<Severity:> croak (fatal), from L<Params::Get>.
B<Cause:> The arguments are neither pairs nor a hash reference.
B<Action:> Pass C<< name => value >> pairs.

=back

=cut

sub new {
	my $class = shift;

	# Handle the rare case of being called as a plain function: CGI::ACL::new().
	# Any first argument is then in $class, so check before parsing the rest
	if(!defined($class) || (!blessed($class) && (ref($class) || !$class->isa(__PACKAGE__)))) {
		Carp::carp(__PACKAGE__ . ': use ->new() not ::new() to instantiate');
		return;
	}

	# Parse arguments uniformly (hashref, named pairs, or no args)
	my $params = Params::Get::get_params(undef, \@_);

	# Checked here, before Object::Configure adds keys of its own.  Private
	# keys are left out, as they are silently removed below
	my @unknown = sort grep { !/\A_/xms && !$KNOWN_ARGUMENTS{$_} } keys %{$params // {}};
	Carp::carp(__PACKAGE__, ': unknown argument(s): ', join(', ', @unknown))
		if(@unknown);

	if(blessed($class)) {
		# Called on an existing object: return a clone with deep-copied sub-hashes
		# so that mutations to the clone do not affect the original.
		$params //= {};
		my %copy = %{$class};
		for my $key (qw(allowed_ips deny_countries allow_countries)) {
			$copy{$key} = { %{$copy{$key}} } if ref($copy{$key}) eq 'HASH';
		}
		# Clear derived caches; they will be rebuilt fresh from the cloned state.
		delete $copy{_cidrlist};
		delete $copy{_cloud_cache};
		delete $copy{_cloud_purge};

		# Strip private/derived keys from caller-supplied params before merging.
		# Accepting _cloud_cache would let a caller pre-seed the DNS result cache
		# to permanently suppress cloud detection for a targeted IP address.
		# Accepting _cidrlist would inject a fabricated CIDR lookup structure.
		# Public keys (deny_cloud, allowed_ips, deny_countries, allow_countries)
		# are intentionally preserved so clone overrides still work.
		my %safe_params = map  { $_ => $params->{$_} }
		                  grep { !/\A_/xms }
		                  keys %{$params};
		return _normalise(bless { %copy, %safe_params }, ref($class));
	}

	# Merge any config-file or environment-variable overrides, then strip any
	# private/cache keys that may have arrived via CGI__ACL__* env vars or a
	# config file.  Private state must be derived at runtime, not supplied externally.
	my $cfg = Object::Configure::configure($class, $params);
	# Without this, keys %{$cfg} would turn undef into an unrestricted object
	Carp::croak(__PACKAGE__, ': Object::Configure returned no settings')
		if(ref($cfg) ne 'HASH');
	delete $cfg->{$_} for grep { /\A_/xms } keys %{$cfg};
	return _normalise(bless $cfg, $class);
}

# _normalise
#
# Purpose:    Turns the values given to new() for the three lists into the
#             hashes which the rest of the module expects.  Environment
#             variables and config files can supply a string or an array.
#
# Entry:      $self - a newly blessed object.
#
# Exit:       Returns $self.  Hashes are copied, with addresses checked and
#             country codes in lower case.  Croaks if a value is some other
#             kind of thing.
#
# Side effects: Carps, through allow_ip(), about invalid addresses.
sub _normalise {
	my $self = shift;

	for my $key (qw(allowed_ips deny_countries allow_countries)) {
		my $value = $self->{$key};
		next if(!defined($value));

		Carp::croak(__PACKAGE__, ": $key must be a string, an array or a hash reference")
			if(ref($value) && (ref($value) ne 'ARRAY') && (ref($value) ne 'HASH'));

		# A string may list several values, separated by commas or spaces.
		# A new hash is always built, so that adding a rule doesn't write to
		# the caller's data
		my @values = (ref($value) eq 'HASH') ? sort(keys %{$value})
			: ref($value) ? @{$value}
			: grep { length } split(/[\s,]+/, $value);
		delete $self->{$key};

		if($key eq 'allowed_ips') {
			# An address list was asked for, so even an empty one denies
			$self->{$key} = {};
			$self->allow_ip($_) for @values;
		} elsif(ref($value) eq 'HASH') {
			# A false value in the caller's hash stays false
			my %codes;
			for my $name (@values) {
				$codes{lc $_} ||= $value->{$name} for _country_codes('deny_country', $name);
			}
			$self->{$key} = \%codes;
		} else {
			my $setter = ($key eq 'deny_countries') ? 'deny_country' : 'allow_country';
			my @codes = _country_codes($setter, @values);
			_set_countries($self->{$key} = {}, \@codes) if(@codes);
		}
	}
	return $self;
}

=head2 allow_ip

Adds an IPv4/IPv6 address or CIDR block to the set of explicitly permitted
clients.  When C<allowed_ips> is non-empty, any client address not matched
by an entry in the set is denied (subject to C<deny_cloud> taking precedence).

=head3 EXAMPLE

    use CGI::ACL;

    # Single address
    my $acl = CGI::ACL->new()->allow_ip('203.0.113.5');

    # Named parameter
    my $acl = CGI::ACL->new()->allow_ip(ip => '203.0.113.5');

    # CIDR block
    my $acl = CGI::ACL->new()->allow_ip(ip => '192.0.2.0/24');

    # Method chaining
    my $acl = CGI::ACL->new()
        ->allow_ip('192.0.2.1')
        ->allow_ip('10.0.0.0/8');

=head3 ARGUMENTS

=over 4

=item ip (required)

A string containing an IPv4 address, an IPv6 address, or a CIDR block
(e.g. C<10.0.0.0/8>).  The format is validated before storage;
syntactically invalid values are rejected with a carp warning and the
object is returned unchanged.  A prefix length must be a number from 0 to 32
for IPv4, or 0 to 128 for IPv6.

An IPv4 entry also admits the same client when it is reported in the
IPv4-mapped IPv6 form, so C<192.0.2.1> admits C<::ffff:192.0.2.1>.  The mapped
form is itself accepted as an address.

=back

=head3 RETURNS

The object itself, to allow method chaining.

=head3 SIDE EFFECTS

On the first call (even if the supplied address is invalid), initialises
C<< $self->{allowed_ips} >> to an empty hashref so that C<all_denied()>
treats the ACL as having IP restrictions configured.  This ensures
fail-closed behaviour: an ACL whose only C<allow_ip()> calls all supplied
invalid addresses denies all traffic rather than allowing it.

On a successful (valid) call, also invalidates the internal CIDR lookup
cache so the next call to C<all_denied()> rebuilds it with the new entry.

=head3 API SPECIFICATION

=head4 Input

    # Compatible with Params::Validate::Strict:
    {
        ip => { type => 'string', regex => qr/\S+/, required => 1 },
    }

=head4 Output

    # Compatible with Return::Set:
    { type => 'object', isa => 'CGI::ACL' }

=head3 MESSAGES

=over 4

=item C<Usage: allow_ip($ip_address)>

B<Severity:> carp (warning).
B<Cause:> Called with no argument, with a non-hash reference, or without
supplying the C<ip> key.
B<Action:> Pass a scalar IP/CIDR string: C<allow_ip('192.0.2.1')> or
C<allow_ip(ip =E<gt> '192.0.2.1')>.

=item C<< allow_ip: 'X' is not a valid IP address or CIDR block >>

B<Severity:> carp (warning).
B<Cause:> The supplied string does not parse as a syntactically valid IPv4
address, IPv6 address, or CIDR block.  The value (truncated to 60 chars in
the message) was not stored.  C<$self->{allowed_ips}> is still initialised
so the ACL remains in fail-closed mode.
B<Action:> Check the supplied string for typos.  Use dotted-quad notation
for IPv4 (e.g. C<192.0.2.1>), colon-hex for IPv6 (e.g. C<2001:db8::1>),
or slash-notation for CIDR (e.g. C<10.0.0.0/8>).

=back

=cut

sub allow_ip {
	my $self = shift;

	# Guard 1: reject non-hash, non-scalar references (e.g. scalar ref passed by mistake)
	my $ref = ref($_[0]);
	if($ref && $ref ne 'HASH') {
		Carp::carp('Usage: allow_ip($ip_address)');
		return $self;
	}

	# Guard 2: require a non-undef 'ip' value (missing key or empty call)
	my $ip = @_ ? Params::Get::get_params('ip', @_)->{'ip'} : undef;
	unless(defined $ip) {
		Carp::carp('Usage: allow_ip($ip_address)');
		return $self;
	}

	# Initialise allowed_ips before format validation so that the early-return
	# guard in all_denied() sees the ACL as "has IP restrictions" even when every
	# supplied address turns out to be invalid.  Without this, an ACL that only
	# received invalid IPs would appear restriction-free and allow all traffic
	# (fail-open).  With an empty hashref, the guard skips its fast path and the
	# IP check finds no match → all_denied returns 1 (deny — fail-closed).
	$self->{allowed_ips} //= {};

	# Validate format before storage: the address must be syntactically valid
	# IPv4 or IPv6, and any prefix length must be in range for that family.
	# Rejecting invalid strings prevents memory accumulation in persistent processes
	# and eliminates the O(n) eval overhead per cidradd on bad entries.
	my ($base, $prefix) = $ip =~ m{\A([^/]+)(?:/(.*))?\z}s;
	unless(
		defined($base) && _is_ip($base) && (
			!defined($prefix) ||
			(($prefix =~ /\A[0-9]{1,3}\z/) && ($prefix <= (($base =~ /:/) ? 128 : 32)))
		)
	) {
		# Truncate the offending value in the message to prevent log flooding
		# when an attacker supplies a very long string (e.g. 64 KiB garbage).
		my $display = length($ip) > 60 ? substr($ip, 0, 60) . '...' : $ip;
		Carp::carp("allow_ip: '$display' is not a valid IP address or CIDR block");
		return $self;
	}

	# Happy path: store the validated address and invalidate the memoised CIDR list
	$self->{allowed_ips}->{$ip} = 1;
	delete $self->{_cidrlist};
	return $self;
}

# ── deny_country ───────────────────────────────────────────────────────────────

=head2 deny_country

Adds one or more countries to the deny list.  Countries are identified by
their ISO 3166-1 alpha-2 codes (case-insensitive).

Passing the special value C<'*'> (wildcard) switches to default-deny mode:
all countries are denied unless they also appear in the allow list set by
C<allow_country()>.

=head3 EXAMPLE

    use CGI::ACL;

    # Deny a single country
    my $acl = CGI::ACL->new()->deny_country('BR');

    # Deny a list of countries
    my $acl = CGI::ACL->new()->deny_country(country => ['BR', 'CN', 'RU']);

    # Default-deny all countries (use with allow_country to whitelist)
    my $acl = CGI::ACL->new()->deny_country('*')->allow_country('US');

=head3 ARGUMENTS

=over 4

=item country (required)

A scalar ISO code, the wildcard C<'*'>, or an array reference of ISO codes.
An empty array reference does nothing, and C<undef> elements are skipped.
A string may list several codes, separated by commas or spaces, as in
C<'CN,RU'>.

=back

=head3 RETURNS

The object itself, to allow method chaining.

=head3 SIDE EFFECTS

Updates C<< $self->{deny_countries} >>.

=head3 NOTES

C<allow_country()> has no effect unless C<deny_country('*')> has been called
first.  Calling C<allow_country()> alone (without the wildcard deny) does
not restrict access.

=head3 API SPECIFICATION

=head4 Input

    # Compatible with Params::Validate::Strict:
    {
        country => {
            type     => [ 'string', 'arrayref' ],
            required => 1,
        },
    }

=head4 Output

    # Compatible with Return::Set:
    { type => 'object', isa => 'CGI::ACL' }

=head3 MESSAGES

=over 4

=item C<Usage: deny_country($country)>

B<Severity:> carp (warning).
B<Cause:> Called with no argument, with a non-hash/non-array reference,
without supplying the C<country> key, or with a list holding something which
is not a country code, such as another reference.  The codes in the rest of
the list are still stored.
B<Action:> Pass a scalar ISO code or arrayref:
C<deny_country('BR')> or C<deny_country(country =E<gt> ['BR','CN'])>.

=back

=cut

sub deny_country {
	my $self = shift;

	# Guard 1: reject references that are neither hashes nor arrays
	my $ref = ref($_[0]);
	if($ref && $ref ne 'HASH' && $ref ne 'ARRAY') {
		Carp::carp('Usage: deny_country($country)');
		return $self;
	}

	# Guard 2: require a non-undef 'country' value
	# get_params() croaks on an empty arrayref, so take a lone one as it is
	my $c = ($ref eq 'ARRAY' && @_ == 1) ? $_[0]
		: @_ ? Params::Get::get_params('country', @_)->{'country'} : undef;
	unless(defined $c) {
		Carp::carp('Usage: deny_country($country)');
		return $self;
	}

	# Guard 3: an empty arrayref is a no-op — do not create deny_countries = {}
	# An empty list, or one with nothing usable in it, changes nothing
	my @codes = _country_codes('deny_country', ref($c) eq 'ARRAY' ? @{$c} : $c);
	return $self unless(@codes);

	_set_countries($self->{deny_countries} //= {}, \@codes);
	return $self;
}

# ── allow_country ──────────────────────────────────────────────────────────────

=head2 allow_country

Adds one or more countries to the explicit permit list.  This is meaningful
only when C<deny_country('*')> has been called first; without the wildcard
deny, this method has no observable effect on access decisions.

=head3 EXAMPLE

    use CGI::ACL;

    # Allow only the UK and US
    my $acl = CGI::ACL->new()
        ->deny_country('*')
        ->allow_country(country => ['GB', 'US']);

    # Single country as positional argument
    my $acl = CGI::ACL->new()->deny_country('*')->allow_country('US');

=head3 ARGUMENTS

=over 4

=item country (required)

A scalar ISO code or an array reference of ISO codes.
An empty array reference does nothing, and C<undef> elements are skipped.
A string may list several codes, separated by commas or spaces, as in
C<'CN,RU'>.

=back

=head3 RETURNS

The object itself, to allow method chaining.

=head3 SIDE EFFECTS

Updates C<< $self->{allow_countries} >>.

=head3 NOTES

Call C<deny_country('*')> before this method; otherwise all traffic is
already allowed by the default-allow rule and the permit list is never
consulted.

=head3 API SPECIFICATION

=head4 Input

    # Compatible with Params::Validate::Strict:
    {
        country => {
            type     => [ 'string', 'arrayref' ],
            required => 1,
        },
    }

=head4 Output

    # Compatible with Return::Set:
    { type => 'object', isa => 'CGI::ACL' }

=head3 MESSAGES

=over 4

=item C<Usage: allow_country($country)>

B<Severity:> carp (warning).
B<Cause:> Called with no argument, with a non-hash/non-array reference,
without supplying the C<country> key, or with a list holding something which
is not a country code, such as another reference.  The codes in the rest of
the list are still stored.
B<Action:> Pass a scalar ISO code or arrayref:
C<allow_country('US')> or C<allow_country(country =E<gt> ['GB','US'])>.

=back

=cut

sub allow_country {
	my $self = shift;

	# Guard 1: reject references that are neither hashes nor arrays
	my $ref = ref($_[0]);
	if($ref && $ref ne 'HASH' && $ref ne 'ARRAY') {
		Carp::carp('Usage: allow_country($country)');
		return $self;
	}

	# Guard 2: require a non-undef 'country' value
	# get_params() croaks on an empty arrayref, so take a lone one as it is
	my $c = ($ref eq 'ARRAY' && @_ == 1) ? $_[0]
		: @_ ? Params::Get::get_params('country', @_)->{'country'} : undef;
	unless(defined $c) {
		Carp::carp('Usage: allow_country($country)');
		return $self;
	}

	# Guard 3: an empty arrayref is a no-op — do not create allow_countries = {}
	# An empty list, or one with nothing usable in it, changes nothing
	my @codes = _country_codes('allow_country', ref($c) eq 'ARRAY' ? @{$c} : $c);
	return $self unless(@codes);

	_set_countries($self->{allow_countries} //= {}, \@codes);
	return $self;
}

# ── deny_cloud ─────────────────────────────────────────────────────────────────

=head2 deny_cloud

Enables blocking of requests that originate from major cloud-hosting
providers.  Detection is performed via verified reverse DNS: the client
IP is looked up, the resulting hostname is forward-confirmed to prevent
spoofing, and the confirmed hostname is matched against a list of
provider-specific patterns.

Covered providers (as of this release): AWS EC2, Google Cloud Compute,
Microsoft Azure, DigitalOcean, Linode/Akamai, Hetzner, OVH.

B<Important:> C<deny_cloud> takes precedence over C<allow_ip>.  An IP
that is explicitly permitted via C<allow_ip()> is still denied if its
reverse DNS resolves to a cloud provider hostname.

=head3 EXAMPLE

    use CGI::ACL;

    my $acl = CGI::ACL->new()->deny_cloud();

    if ($acl->all_denied()) {
        print "Cloud-hosted clients are not permitted.\n";
        exit;
    }

=head3 ARGUMENTS

None.

=head3 RETURNS

The object itself, to allow method chaining.

=head3 SIDE EFFECTS

Sets C<< $self->{deny_cloud} >> to C<1>.

=head3 NOTES

IPv4 and IPv6 clients are both subject to the cloud check.  An IPv4-mapped
IPv6 address, such as C<::ffff:192.0.2.1>, is checked as the IPv4 address which
it holds.  Private, loopback and link-local addresses cannot belong to a cloud
provider, so they are not looked up.  A client with
no reverse DNS record, or whose forward confirmation fails, is treated as
a non-cloud host and allowed through the cloud check (though it may still
be denied by other rules).

DNS lookups are performed synchronously, using L<Net::DNS>.  They give up
after C<dns_timeout> seconds (default 2), and the client is then treated as a
non-cloud host.  That answer is not cached, so the next call tries again.
The same applies if no reply can be obtained at all, for example when the
network is down or the process has run out of file descriptors.

=head3 API SPECIFICATION

=head4 Input

    # No parameters accepted.
    {}

=head4 Output

    # Compatible with Return::Set:
    { type => 'object', isa => 'CGI::ACL' }

=head3 MESSAGES

This method emits no messages.

=cut

sub deny_cloud {
	my $self = shift;

	# Mark cloud-origin blocking as active
	$self->{deny_cloud} = 1;
	return $self;
}

# ── deny_all_countries ─────────────────────────────────────────────────────────

=head2 deny_all_countries

Convenience method equivalent to C<deny_country('*')>.  Switches the ACL
into default-deny mode for country checks: every country is denied unless
it also appears in the permit list added by C<allow_country()>.

This is the idiomatic way to build an allowlist-only country policy without
spelling out the wildcard literal.

=head3 EXAMPLE

    use CGI::ACL;

    # Allow only the UK and US; deny every other country
    my $acl = CGI::ACL->new()
        ->deny_all_countries()
        ->allow_country('GB')
        ->allow_country('US');

    if ($acl->all_denied(lingua => $lingua)) {
        print "Your country is not permitted.\n";
        exit;
    }

=head3 ARGUMENTS

None.

=head3 RETURNS

The object itself, to allow method chaining.

=head3 SIDE EFFECTS

Sets C<< $self->{deny_countries}{'*'} >> to C<1>, activating default-deny
mode.  C<allow_country()> calls made before or after this method both take
effect - evaluation order is irrelevant because all data is applied at
C<all_denied()> call time.

=head3 NOTES

C<allow_country()> has no restrictive effect unless this method (or
C<deny_country('*')>) has also been called.

=head3 API SPECIFICATION

=head4 Input

    # No parameters accepted.
    {}

=head4 Output

    # Compatible with Return::Set:
    { type => 'object', isa => 'CGI::ACL' }

=head3 MESSAGES

This method emits no messages.

=cut

sub deny_all_countries {
	my $self = shift;

	# Sugar for deny_country('*'): sets the wildcard sentinel that switches
	# all_denied() into default-deny mode for country checks.
	_set_countries($self->{deny_countries} //= {}, $WILDCARD);
	return $self;
}

# ── all_denied ─────────────────────────────────────────────────────────────────

=head2 all_denied

Evaluates every active restriction against the current client and returns
C<1> (deny) or C<0> (allow).

The evaluation order is:

=over 4

=item 1.

If B<no> restrictions are configured at all, return C<0> (allow).

=item 2.

Validate C<REMOTE_ADDR> as a syntactically correct IPv4 or IPv6 address.
If it is missing or malformed, return C<1> (deny).

=item 3.

If C<deny_cloud> is set, perform a verified reverse-DNS lookup.  If the
hostname matches a cloud provider, return C<1> (deny) immediately,
regardless of C<allowed_ips>.  If the IP is not a cloud host and no
other restrictions are active, return C<0> (allow).

=item 4.

If C<allowed_ips> is set, check the client address against the exact-match
hash and then the CIDR list.  Return C<0> (allow) on a match.

=item 5.

If country restrictions are set, resolve the client's country via the
C<lingua> argument.  Apply default-deny or default-allow country logic.
If no lingua is provided, emit a warning and return C<1> (deny).

=back

Note that localhost (C<127.0.0.1>) is B<not> automatically allowed once
any restriction is configured; call C<allow_ip('127.0.0.1')> explicitly.

=head3 EXAMPLE

    use CGI::Lingua;
    use CGI::ACL;

    my $acl = CGI::ACL->new()->allow_ip('8.35.80.39');

    if ($acl->all_denied()) {
        print "You are not allowed to view this site.\n";
        exit;
    }

    # Country check
    my $acl2 = CGI::ACL->new()
        ->deny_country('*')
        ->allow_country('US');

    if ($acl2->all_denied(lingua => CGI::Lingua->new(supported => ['en']))) {
        print "US-only site.\n";
        exit;
    }

=head3 ARGUMENTS

=over 4

=item lingua (optional)

A L<CGI::Lingua> object (or any object with a C<country()> method returning
an ISO 3166-1 alpha-2 code or C<undef>).  Required when country restrictions
are active; ignored otherwise.

=back

=head3 RETURNS

C<1> if access is denied, C<0> if access is allowed.

When country restrictions are active, a client whose country cannot be found
is denied.  That includes a C<country()> method which returns a false value or
a reference, dies or does not exist.

=head3 SIDE EFFECTS

When the cloud check looks a client up, other than on Windows, C<SIGALRM> and
C<alarm()> are used to limit the wait.  The caller's handler and pending alarm
are restored afterwards, without deducting the time which the lookup took.

C<$@> may be cleared.

May populate or update C<< $self->{_cidrlist} >> (the memoised CIDR lookup
structure) and C<< $self->{_cloud_cache} >> (the per-object DNS result
cache, keyed by IP address string) as performance optimisations.

=head3 API SPECIFICATION

=head4 Input

    # Compatible with Params::Validate::Strict:
    {
        lingua => { type => 'object', optional => 1 },
    }

=head4 Output

    # Compatible with Return::Set:
    { type => 'integer', min => 0, max => 1 }

=head3 MESSAGES

=over 4

=item C<Usage: all_denied($lingua)>

B<Severity:> carp (warning).
B<Cause:> Country restrictions are active (C<deny_country> or
C<deny_all_countries> was called) but no C<lingua> argument was supplied.
B<Action:> Pass a C<CGI::Lingua> object:
C<all_denied(lingua =E<gt> $lingua)>.

=item C<all_denied: lingua must be a blessed object>

B<Severity:> carp (warning).
B<Cause:> The C<lingua> argument is not an object.
B<Action:> Pass a C<CGI::Lingua> object.

=back

=head3 PSEUDOCODE

    IF no restrictions configured THEN
        RETURN 0  (allow -- fast path)

    raw := REMOTE_ADDR // '127.0.0.1'
    -- \A and \z anchors (not ^ / $): \z never matches before a trailing \n
    IF raw not matched by /\A IPv4-or-IPv6 \z/ THEN
        RETURN 1  (deny -- bad or injected address)
    -- Detaint: extract addr via character-class capture so the value
    -- is clean under Perl -T taint mode for all downstream callers
    addr := capture [0-9A-Fa-f:.]+ from raw

    IF deny_cloud is set THEN
        consult per-object cache keyed by addr (TTL 300 s)
        IF cache miss THEN
            is_cloud := _is_cloud_host(addr)  [DNS; may throw]
            IF no error THEN cache result END IF
        END IF
        IF is_cloud THEN RETURN 1 (deny -- cloud host)
        IF no meaningful further restrictions THEN RETURN 0 (allow)
        -- "meaningful" means that allowed_ips or deny_countries is set
        -- allow_countries alone is not meaningful (never changes the decision)
    END IF

    IF allowed_ips is set THEN
        IF addr matches exact-match entry THEN RETURN 0 (allow)
        IF addr falls inside any CIDR range THEN RETURN 0 (allow)
    END IF

    IF deny_countries is set THEN
        -- Premise: allow_countries alone is vacuous (always returns 0 in
        -- non-wildcard mode); if only allow_countries was set, earlier guards
        -- already returned 0.  This condition is therefore necessary and sufficient.
        IF no lingua supplied THEN carp; RETURN 1 (deny)
        IF lingua is not a blessed object THEN carp; RETURN 1 (deny)
        country := lingua->country()   [wrapped in eval]
        IF country is falsy (undef / "" / "0") THEN RETURN 1 (deny)
        country := lc(country)
        -- Transitive reduction: deny_countries is provably non-nil here.
        IF wildcard (*) in deny_countries THEN
            IF country in allow_countries THEN RETURN 0 (allow)
            ELSE                               RETURN 1 (deny)
        ELSE
            IF country in deny_countries THEN RETURN 1 (deny)
            ELSE                              RETURN 0 (allow)
        END IF
    END IF

    RETURN 1  (deny -- no rule permitted the request)

=cut

sub all_denied {
	my $self = shift;

	# Fast-path: if no meaningful restrictions are configured, allow immediately.
	# allow_countries is intentionally omitted: it only has effect when paired
	# with deny_countries('*').  Including it would cause allow_country() alone
	# to trigger a country lookup that then denies on undef — contradicting the
	# documented "allow_country alone has no effect" behaviour.
	if(
		(!defined($self->{allowed_ips}))    &&
		(!defined($self->{deny_countries})) &&
		(!$self->{deny_cloud})
	) {
		return 0;
	}

	# Determine the client address, falling back to localhost when absent.
	# Use // (defined-or) not || to avoid treating "0" or "" as absent.
	my $raw = $ENV{REMOTE_ADDR} // $DEFAULT_ADDR;

	# Reject addresses that are not syntactically valid IPv4 or IPv6.
	# Use \A and \z (not ^ and $): \z is the absolute end-of-string anchor
	# and never matches before a trailing \n as $ does in Perl.
	return 1 unless _is_ip($raw);

	# Detaint: format is proved above; extract via a character-class capture.
	# All IP/IPv6 chars are [0-9A-Fa-f:.]; the capture eliminates taint so that
	# $addr never propagates a tainted value to callers that are -T sensitive.
	my ($addr) = $raw =~ /\A([0-9A-Fa-f:.]+)\z/;
	return 1 unless defined $addr;    # unreachable; belt-and-suspenders

	# ── Cloud check (highest precedence; overrides allow_ip) ────────────────
	if($self->{deny_cloud}) {
		# Consult the per-object cache before performing any DNS round-trips.
		# The cache stores {result, expires} keyed by IP address string.
		# This eliminates repeated DNS queries for the same IP within the TTL.
		my $cached = $self->{_cloud_cache} && $self->{_cloud_cache}{$addr};
		my ($is_cloud, $dns_error);
		if($cached && $cached->{expires} > time()) {
			$is_cloud = $cached->{result};
		} else {
			# Cache miss: perform the verified reverse-DNS lookup.
			# Wrap in eval: DNS failures must not kill the CGI process; fail safe.
			$is_cloud = eval { _is_cloud_host($addr, $self->{dns_timeout}) };
			$dns_error = $@;
			undef $@;   # we have captured the error; clear $@ so callers are not confused

			# Only cache definitive answers; errors are retried on the next request.
			unless($dns_error) {
				my $now = time();
				my $cache = $self->{_cloud_cache} //= {};

				# So that a long-lived object doesn't keep every address it
				# has seen.  Once in each lifetime is enough, and saves
				# reading the whole cache on every lookup
				if($now >= ($self->{_cloud_purge} // 0)) {
					delete @{$cache}{ grep { $cache->{$_}{expires} <= $now } keys %{$cache} };
					$self->{_cloud_purge} = $now + $CLOUD_CACHE_TTL;
				}
				$cache->{$addr} = {
					result  => $is_cloud,
					expires => $now + $CLOUD_CACHE_TTL,
				};
			}
		}
		return 1 if !$dns_error && $is_cloud;

		# Non-cloud and no other meaningful restrictions: allow immediately.
		# Premise: allow_country alone (without deny_country('*')) never changes
		# the access decision — it always allows.
		# Premise: the early-return guard excludes allow_countries for this reason.
		# Conclusion: after the cloud check passes, apply the same principle —
		# allow_countries alone is not a "meaningful further restriction".
		# Including it here would cause deny_cloud()->allow_country('X') without
		# a lingua argument to carp and deny, contradicting documented semantics.
		return 0 unless $self->{allowed_ips}
		             || $self->{deny_countries};
	}

	# ── IP / CIDR allow-list check ──────────────────────────────────────────
	if($self->{allowed_ips}) {
		# Check for an exact-match entry first (fast path)
		return 0 if $self->{allowed_ips}->{$addr};

		# Build and memoise the CIDR lookup structure on first use.
		# Wrap in eval: Net::CIDR dies on non-IP strings (injection attempts).
		if(!$self->{_cidrlist}) {
			my @cidrlist;
			for my $block (keys %{$self->{allowed_ips}}) {
				eval { @cidrlist = Net::CIDR::cidradd($block, @cidrlist) };
			}
			$self->{_cidrlist} = \@cidrlist;
		}

		# Check whether the address falls inside any allowed CIDR range.
		# Wrap in eval in case the list was built from partly-invalid entries.
		my $in_cidr = eval { Net::CIDR::cidrlookup($addr, @{$self->{_cidrlist}}) };
		return 0 if $in_cidr;
	}

	# ── Country check ───────────────────────────────────────────────────────
	# Premise: allow_countries alone (without deny_countries) always produces 0.
	# Premise: if only allow_countries is set, the early-return guard or the
	#          cloud fast-path has already returned 0 before we get here.
	# Conclusion: deny_countries being non-empty is the necessary and sufficient
	#             condition for the country check to have any effect — allow_countries
	#             alone is vacuous here.  Removing it from the condition eliminates
	#             an unnecessary lingua lookup and carps for that edge case.
	if($self->{deny_countries}) {
		# Premise: we are inside this block iff deny_countries is defined and non-empty.
		# Transitive reduction: all inner $self->{deny_countries} && guards are redundant.
		my $lingua = @_ ? Params::Get::get_params('lingua', @_)->{'lingua'} : undef;

		unless($lingua) {
			# Country restrictions active but no lingua was provided
			Carp::carp('Usage: all_denied($lingua)');
			return 1;
		}

		# Reject non-objects to avoid "can't call method on non-ref" crashes
		unless(blessed($lingua)) {
			Carp::carp('all_denied: lingua must be a blessed object');
			return 1;
		}

		# Resolve and normalise the client's country code.
		# Wrap in eval: the object may not implement country().
		my $country_val = eval { $lingua->country() };
		if($@) { undef $@; return 1 }   # method missing or threw — deny
		# undef, a false value or a stray reference => unknown country => deny
		my $country = $country_val;
		return 1 unless($country && _is_code($country));
		$country = lc $country;

		# Default-deny mode: deny_countries contains the wildcard sentinel.
		# Premise: deny_countries is defined (proved above); no redundant && guard needed.
		if($self->{deny_countries}->{$WILDCARD}) {
			return ($self->{allow_countries} && $self->{allow_countries}->{$country})
				? 0   # country is explicitly permitted
				: 1;  # not in the permit list; deny
		}

		# Default-allow mode: deny only explicitly listed countries.
		# Premise: deny_countries is defined and non-wildcard.
		return $self->{deny_countries}->{$country} ? 1 : 0;
	}

	# Fall-through: no rule allowed the request; deny
	return 1;
}

# ── Internal helpers ──────────────────────────────────────────────────────────

# _is_code / _country_codes / _is_ip
#
# _is_code:       true for a plain string, or an object which stringifies.
# _country_codes: returns the usable country codes among @values.  A string
#                 may list several, separated by commas or spaces; one with
#                 nothing but separators is kept as it is.  undef is
#                 skipped quietly; a reference would be stored as "ARRAY(0x...)"
#                 and match nobody, so it is reported.
# _is_ip:         true for a syntactically valid IPv4 or IPv6 address,
#                 including the IPv4-mapped form ::ffff:192.0.2.1, which
#                 Regexp::Common does not recognise.
sub _is_code {
	my $value = shift;

	return !ref($value) || (blessed($value) && overload::Method($value, q{""}));
}

sub _country_codes {
	my ($setter, @values) = @_;

	my @defined = grep { defined } @values;
	my @codes = grep { _is_code($_) } @defined;

	Carp::carp("Usage: $setter(\$country)") if(@codes != @defined);

	return map {
		my @parts = grep { length } split(/[\s,]+/, $_);
		@parts ? @parts : $_
	} @codes;
}

sub _is_ip {
	my $address = shift;

	return 1 if($address =~ /\A$RE{net}{IPv4}\z/o || $address =~ /\A$RE{net}{IPv6}\z/o);

	return ($address =~ /\A[0-9A-Fa-f:]*:[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z/) &&
		defined(Socket::inet_pton(Socket::AF_INET6, $address));
}

# _set_countries
#
# Purpose:    Shared logic for deny_country() and allow_country().  Inserts one
#             or more lowercased country codes into the supplied hashref.
#
# Entry:      $hashref  - the target hash (already initialised by caller)
#             $value    - a scalar country code OR an arrayref of codes
#
# Exit:       Returns nothing (modifies $hashref in place).
#
# Side effects: Modifies the caller-supplied hashref.
#
# Notes:      Keys are forced to lower case for case-insensitive comparison.
sub _set_countries :Protected {
	my ($hashref, $value) = @_;

	# Handle both a single country code and a list reference.
	# Skip undef elements to avoid "uninitialised value" warnings.
	if(ref($value) eq 'ARRAY') {
		$hashref->{lc $_} = 1 for grep { defined } @{$value};
	} else {
		$hashref->{lc $value} = 1;
	}
	return;
}

# _is_cloud_host
#
# Purpose:    Determines whether a given IP address belongs to a major cloud
#             provider by performing a verified reverse-DNS lookup and then
#             matching the confirmed hostname against @CLOUD_PATTERNS.
#
# Entry:      $ip      - a validated IPv4 or IPv6 address string.
#             $timeout - the number of seconds to wait, or undef.
#
# Exit:       Returns 1 (cloud host) or 0 (not a cloud host / no PTR record).
#
# Side effects: Performs DNS lookups; may block for up to $timeout seconds
#               on non-Windows platforms.
#
# Notes:      An IP with no PTR record, or whose forward confirmation fails,
#             returns 0 (not cloud).  This is the safe default because
#             legitimate cloud providers consistently set rDNS records.
sub _is_cloud_host :Protected {
	my ($ip, $timeout) = @_;

	# An IPv4-mapped address has no reverse record of its own under ip6.arpa,
	# so look up the IPv4 address which it holds
	if($ip =~ /:/) {
		my $packed = Socket::inet_pton(Socket::AF_INET6, $ip);
		$ip = inet_ntoa(substr($packed, 12))
			if(defined($packed) && (substr($packed, 0, 12) eq ("\0" x 10) . "\xff\xff"));
	}

	# Private, loopback, and link-local addresses are never cloud provider IPs.
	# Skipping DNS for these eliminates the most common source of timeouts in
	# development environments and internal-network deployments.
	return 0 if $ip =~ $PRIVATE_IP_RE;

	# Attempt a verified reverse DNS lookup; returns undef on failure
	my $hostname = _verified_rdns($ip, $timeout) or return 0;

	# RFC 1035 §3.1: FQDNs are at most 253 characters.  Reject longer strings
	# before running all cloud patterns; protocol-invalid hostnames are never
	# genuine cloud provider names, and the check costs one integer comparison.
	return 0 if length($hostname) > 253;

	# Compare the confirmed hostname against every known cloud pattern
	for my $pattern (@CLOUD_PATTERNS) {
		return 1 if $hostname =~ $pattern;
	}
	return 0;
}

# _verified_rdns
#
# Purpose:    Performs a two-step DNS verification to prevent rDNS spoofing:
#               1. Reverse lookup: IP -> hostname
#               2. Forward confirmation: hostname -> [IPs]; IP must appear
#
# Entry:      $ip - a syntactically valid IPv4 or IPv6 address string.
#
# Exit:       Returns the confirmed hostname string on success, undef otherwise.
#             undef is returned when:
#               - $ip cannot be packed (invalid address)
#               - no PTR record exists
#               - forward lookup does not include the original IP
#               - DNS lookup times out (non-Windows only)
#
# Side effects: Performs two DNS round-trips; installs and restores a temporary
#               SIGALRM handler on non-Windows platforms.
#
# Notes:      On non-Windows platforms a $timeout-second alarm is set to
#             prevent CGI workers from blocking indefinitely on slow resolvers.
#             alarm(0) is called inside the eval to close the race window
#             between eval exit and the outer alarm(0) call.
sub _verified_rdns :Protected {
	my ($ip, $timeout) = @_;

	# alarm() takes whole seconds, and 0 would switch it off
	# A huge value would overflow alarm() and cancel the caller's own timer
	$timeout = $DNS_TIMEOUT
		unless(defined($timeout) && ($timeout =~ /\A[1-9][0-9]*\z/) && ($timeout <= $MAX_DNS_TIMEOUT));

	# A DNS timeout die is internal control flow, caught by all_denied().
	# Hide it from any caller-installed __DIE__ hook (CGI::Carp,
	# Carp::Always, ...) which would otherwise log it as an error.
	local $SIG{__DIE__} = 'DEFAULT';

	# Determine address family and produce the packed binary address
	my ($family, $packed);
	if($ip =~ /:/) {
		# IPv6: use inet_pton which handles all valid IPv6 formats
		$family = Socket::AF_INET6;
		$packed = Socket::inet_pton(Socket::AF_INET6, $ip) or return;
	} else {
		# IPv4: not inet_aton(), which looks up anything else as a host name
		$family = AF_INET;
		$packed = Socket::inet_pton(AF_INET, $ip) or return;
	}

	# Normalise the IP to canonical form for reliable string comparison.
	# This handles abbreviated IPv6 forms such as '::1' vs '0:0:...:1'.
	my $canonical = ($family == AF_INET)
		? inet_ntoa($packed)
		: Socket::inet_ntop(Socket::AF_INET6, $packed);

	my ($hostname, @forward_ips);

	if($^O ne 'MSWin32') {
		# Non-Windows: guard against indefinitely-blocking DNS calls
		local $SIG{ALRM} = sub { die "DNS timeout: $ip" };
		# This bounds the two lookups together.  It cannot interrupt the
		# system resolver, which is why they are made with Net::DNS
		my $old_alarm = alarm($timeout) // 0;
		eval {
			# Step 1: reverse lookup (IP -> hostname)
			$hostname = _reverse_lookup($canonical, $packed, $family, $timeout);
			if($hostname) {
				# Step 2: forward lookup (hostname -> IP list)
				@forward_ips = _rdns_forward($hostname, $family, $timeout);
			}
			# Restore the previous alarm inside the eval to close the
			# race window between eval exit and the outer alarm() call.
			alarm($old_alarm);
		};
		# Belt-and-suspenders: restore the previous alarm whether eval threw or not
		alarm($old_alarm);
		my $err = $@;
		undef $@;
		# A timeout is not an answer: pass it on, so that it isn't cached
		die $err if($err =~ /\ADNS (?:timeout|failure):/);
		return if($err || !$hostname);
	} else {
		# Windows: no alarm support; perform lookups synchronously
		$hostname = _reverse_lookup($canonical, $packed, $family, $timeout) or return;

		# Forward lookup to confirm the hostname maps back to the original IP
		@forward_ips = _rdns_forward($hostname, $family, $timeout);
	}

	# Step 3: the hostname is only trusted if a forward record confirms the IP
	return (grep { $_ eq $canonical } @forward_ips) ? $hostname : undef;
}

# _query
#
# Purpose:    Asks the DNS a question, giving up after a set time.
#
# Entry:      $name    - the name, or address, to ask about.
#             $type    - the record type, e.g. 'PTR'.
#             $timeout - the number of seconds to wait for an answer.
#
# Exit:       Returns the matching records, or an empty list if there are
#             none.  Dies with "DNS timeout: ..." if no answer arrives in time,
#             or "DNS failure: ..." if Net::DNS fails or gets no reply.
#
# Side effects: Reads the system's resolver configuration and performs a DNS
#               lookup.
sub _query {
	my ($name, $type, $timeout) = @_;

	my ($resolver, $reply);
	eval {
		$resolver = Net::DNS::Resolver->new(
			retry => 1,
			retrans => $timeout,
			udp_timeout => $timeout,
			tcp_timeout => $timeout,
		);
		$reply = $resolver->send($name, $type);
	};
	my $error = $@;
	undef $@;
	# The alarm which bounds the caller must not be swallowed here
	die $error if($error =~ /\ADNS timeout:/);

	# No reply at all says nothing about the client, so it must not be cached.
	# Net::DNS may also give up before the caller's alarm does
	if($error || !$reply) {
		die "DNS timeout: $name\n"
			if(!$error && (($resolver->errorstring() // '') =~ /timed out/));
		die "DNS failure: $name\n";
	}

	return grep { $_->type() eq $type } $reply->answer();
}

# _reverse_lookup
#
# Purpose:    Finds the host name of an address, without waiting longer than
#             the timeout.  gethostbyaddr() is not used for public addresses
#             because nothing can stop it once it has started.
#
# Entry:      $ip      - the address in its canonical form.
#             $packed  - the same address in binary form.
#             $family  - address family: AF_INET or Socket::AF_INET6.
#             $timeout - the number of seconds to wait for an answer.
#
# Exit:       Returns the host name, or undef.
#
# Side effects: Performs a DNS PTR lookup.
#
# Notes:      Local addresses are left to the system, which knows them from
#             /etc/hosts.
sub _reverse_lookup {
	my ($ip, $packed, $family, $timeout) = @_;

	return scalar(gethostbyaddr($packed, $family)) if($ip =~ $PRIVATE_IP_RE);

	my ($ptr) = _query($ip, 'PTR', $timeout);
	return $ptr ? $ptr->ptrdname() : undef;
}

# _rdns_forward
#
# Purpose:    Resolves a hostname to a list of IP address strings for use in
#             the forward-confirmation step of _verified_rdns().
#
# Entry:      $hostname - the fully-qualified domain name to resolve.
#             $family   - address family: AF_INET or Socket::AF_INET6.
#
# Exit:       Returns a list of IP address strings (may be empty on failure).
#
# Side effects: Performs a DNS A or AAAA lookup.
#
# Notes:      For IPv4 uses the classic inet_aton/inet_ntoa chain.
#             For IPv6 uses Socket::getaddrinfo and Socket::getnameinfo
#             (which need Socket 2.000, first shipped with Perl 5.14).
sub _rdns_forward {
	my ($hostname, $family, $timeout) = @_;

	# A name with a dot in it is looked up in the DNS, where the wait can be
	# limited.  Other names, and addresses, are left to the system
	if(($hostname =~ /\./) && ($hostname !~ /\A(?:$RE{net}{IPv4})\z/)) {
		my $type = ($family == AF_INET) ? 'A' : 'AAAA';
		# Spelt the same way as the address they are compared with
		# TODO: Data Flow Anomaly - ~U: a record with no data has no address,
		# which makes Net::DNS warn and gives 0.0.0.0 or ::
		return map { Socket::inet_ntop($family, Socket::inet_pton($family, $_->address())) }
			_query($hostname, $type, $timeout || $DNS_TIMEOUT);
	}

	# IPv4 path: resolve ALL A records and convert each packed address to a string.
	# gethostbyname() returns the full address list; inet_aton() silently discards
	# every record after the first.  Returning the complete set prevents false-negative
	# forward confirmation when the confirming IP is not the first result from the
	# resolver (which is common for cloud providers with multiple A records per PTR).
	# Some resolver configurations (and test environments) do not return results
	# when gethostbyname() is called with a dotted-quad string; fall back to
	# inet_aton() in that case, which always handles dotted-quads directly.
	if($family == AF_INET) {
		my (undef, undef, undef, undef, @packed) = gethostbyname($hostname);
		my @addrs = map { inet_ntoa($_) } @packed;
		return @addrs if @addrs;
		my $packed = inet_aton($hostname);
		return $packed ? (inet_ntoa($packed)) : ();
	}

	# IPv6 path: use getaddrinfo to resolve AAAA records
	my ($err, @addrs) = Socket::getaddrinfo(
		$hostname, undef,
		{ family => $family, socktype => SOCK_STREAM },
	);
	return () if $err;

	# Convert each opaque sockaddr to a numeric IP string
	my @ips;
	for my $addr_info (@addrs) {
		my ($e, $host) = Socket::getnameinfo(
			$addr_info->{addr}, Socket::NI_NUMERICHOST,
		);
		push @ips, $host unless $e;
	}
	return @ips;
}

=head1 AUTHOR

Nigel Horne, C<< <njh at nigelhorne.com> >>

=head1 BUGS

Please report any bugs or feature requests at
L<https://github.com/nigelhorne/CGI-ACL/issues>.

A VPN or proxy will most likely bypass IP-based access control.

=head1 SEE ALSO

=over 4

=item * L<CGI::Lingua>

=item * L<Configure an Object at Runtime|Object::Configure>

=item * L<Net::CIDR>

=item * L<Test Dashboard|https://nigelhorne.github.io/CGI-ACL/coverage/>

=back

=head1 SUPPORT

    perldoc CGI::ACL

=over 4

=item * MetaCPAN: L<https://metacpan.org/release/CGI-ACL>

=item * Issues: L<https://github.com/nigelhorne/CGI-ACL/issues>

=item * CPANTS: L<http://cpants.cpanauthors.org/dist/CGI-ACL>

=item * CPAN Testers: L<http://matrix.cpantesters.org/?dist=CGI-ACL>

=back

=head1 LIMITATIONS

=over 4

=item *

A VPN or anonymous proxy will likely bypass IP-based access control and may
defeat country detection as well.

=item *

Country detection relies on L<CGI::Lingua> and its underlying GeoIP database,
which must be updated regularly.  GeoIP databases are never fully accurate;
satellite and mobile networks in particular can be misattributed.

=item *

Cloud detection depends on provider-maintained reverse-DNS records.  A cloud
host whose PTR record does not follow its provider's naming convention will
not be detected.  Conversely, a legitimate host whose PTR record accidentally
matches a cloud pattern could be falsely denied.

=item *

DNS lookups are synchronous.  Each uncached IP can be delayed by up to
C<dns_timeout> seconds (on Windows, by up to that for each of the two lookups).
A cloud host whose name server is slower than that is not detected, and
every request from such a client waits again, as timeouts are not cached.
Lookups of public addresses do not read the F<hosts> file.  For persistent processes
(FastCGI, mod_perl) the built-in per-object cache (C<$CLOUD_CACHE_TTL> seconds)
mitigates this significantly.

=item *

The per-object DNS result cache is neither shared between processes nor
persistent across objects.  Under a pre-forking server each worker child
maintains an independent cache.

=item *

C<_is_cloud_host>, C<_verified_rdns> and C<_set_countries> are protected with
L<Sub::Protected>: only this class and its subclasses may call them.  The check
is skipped when C<$ENV{HARNESS_ACTIVE}> is set, as it is under C<prove>, so that
white-box tests can call them.  The other private methods are not protected;
the leading C<_> is all that marks them as internal.

=item *

An optional rate-limiting feature (to block brute-force attacks) has not yet
been implemented.  It would require persistent shared state (e.g. Redis or an
in-memory cache) beyond this module's current dependency set.

=back

=head1 FORMAL SPECIFICATION

=head2 new

    ──────────────── ACLState ────────────────────────────────────────
      allowed_ips    : IP_Str ⇸ Bool
      deny_countries : Country ⇸ Bool
      allow_countries: Country ⇸ Bool
      deny_cloud     : Bool
      _cidrlist      : [CIDR_Str]?   -- memoised; cleared on allow_ip
      _cloud_cache   : IP_Str ⇸ {result: Bool, expires: Nat}?
    ──────────────────────────────────────────────────────────────────

    ─────────────── New ──────────────────────────────────────────────
      class  : ClassName ∪ ACLState
      params : ACLState?
      ─────────────────────────────────────────────────────────────────
      -- strip_private: removes keys whose names begin with '_'
      blessed(class) ⟹
        result! = bless( deepcopy(class) ∪ strip_private(params),
                         ref(class) )                    -- clone
      ¬blessed(class) ⟹
        result! = bless( strip_private(configure(class, params)),
                         class )
    ──────────────────────────────────────────────────────────────────

=head2 allow_ip

    ─────────────── AllowIP ──────────────────────────────────────────
      ΔACL
      ip? : IP_Str                 -- must satisfy valid_ip(ip?)
      -- valid_ip covers addr[/n], with n ≤ 32 (IPv4) or n ≤ 128 (IPv6)
      ─────────────────────────────────────────────────────────────────
      allowed_ips' = allowed_ips₀ // {}   -- initialised on every call
      valid_ip(ip?) ⟹
        allowed_ips' = allowed_ips' ∪ { ip? ↦ 1 }
        _cidrlist'   = ∅          -- cache invalidated
      ¬valid_ip(ip?) ⟹
        allowed_ips' = allowed_ips' -- only initialisation, no entry
        _cidrlist'   = _cidrlist
      deny_countries' = deny_countries
      allow_countries' = allow_countries
      deny_cloud'     = deny_cloud
    ──────────────────────────────────────────────────────────────────

=head2 deny_country

    ─────────────── DenyCountry ─────────────────────────────────────
      ΔACL
      country? : ISO_Code ∪ {'*'} ∪ seq ISO_Code
      ─────────────────────────────────────────────────────────────────
      country? ∈ seq ISO_Code ⟹
        deny_countries' = deny_countries ∪
                          { lc(c) ↦ 1 | c ∈ country? }
      country? ∉ seq ISO_Code ⟹
        deny_countries' = deny_countries ∪ { lc(country?) ↦ 1 }
      allow_countries' = allow_countries
      allowed_ips'     = allowed_ips
      deny_cloud'      = deny_cloud
    ──────────────────────────────────────────────────────────────────

=head2 allow_country

    ─────────────── AllowCountry ────────────────────────────────────
      ΔACL
      country? : ISO_Code ∪ seq ISO_Code
      ─────────────────────────────────────────────────────────────────
      country? ∈ seq ISO_Code ⟹
        allow_countries' = allow_countries ∪
                           { lc(c) ↦ 1 | c ∈ country? }
      country? ∉ seq ISO_Code ⟹
        allow_countries' = allow_countries ∪ { lc(country?) ↦ 1 }
      deny_countries' = deny_countries
      allowed_ips'    = allowed_ips
      deny_cloud'     = deny_cloud
    ──────────────────────────────────────────────────────────────────

=head2 deny_cloud

    ─────────────── DenyCloud ───────────────────────────────────────
      ΔACL
      ─────────────────────────────────────────────────────────────────
      deny_cloud'     = 1
      allowed_ips'    = allowed_ips
      deny_countries' = deny_countries
      allow_countries'= allow_countries
      _cidrlist'      = _cidrlist
    ──────────────────────────────────────────────────────────────────

=head2 deny_all_countries

    ─────────────── DenyAllCountries ────────────────────────────────
      ΔACL
      ─────────────────────────────────────────────────────────────────
      deny_countries' = deny_countries ∪ { '*' ↦ 1 }
      allow_countries' = allow_countries
      allowed_ips'    = allowed_ips
      deny_cloud'     = deny_cloud
    ──────────────────────────────────────────────────────────────────

=head2 all_denied

    ──────────────────────── AllDenied ──────────────────────────────
      ΞACL                          -- state unchanged (modulo cache)
      addr    : IPv4 ∪ IPv6         -- REMOTE_ADDR or DEFAULT_ADDR
      lingua? : Lingua              -- country resolver (optional)
      result! : {0, 1}              -- 0 = allow, 1 = deny
      ─────────────────────────────────────────────────────────────────
      no_restrictions(self) ⟹ result! = 0

      ¬valid_ip(addr) ⟹ result! = 1

      deny_cloud = 1 ∧ is_cloud(addr) ⟹ result! = 1
      deny_cloud = 1 ∧ ¬is_cloud(addr)
        ∧ allowed_ips = ∅ ∧ deny_countries = ∅ ⟹ result! = 0
        -- allow_countries is intentionally absent: it never changes the result
        -- without deny_countries('*'), so it is not a meaningful restriction.

      addr ∈ dom(allowed_ips) ⟹ result! = 0
      cidr_match(addr, allowed_ips) ⟹ result! = 0

      deny_countries ≠ ∅ ∧ lingua? = ∅ ⟹ result! = 1
        -- allow_countries alone is vacuous; only deny_countries triggers the check.
      lingua?.country() = undef ⟹ result! = 1

      deny_countries('*') = 1
        ∧ allow_countries(lc(lingua?.country())) = 1 ⟹ result! = 0
      deny_countries('*') = 1
        ∧ allow_countries(lc(lingua?.country())) ≠ 1 ⟹ result! = 1

      deny_countries('*') ≠ 1
        ∧ deny_countries(lc(lingua?.country())) = 1 ⟹ result! = 1
      deny_countries('*') ≠ 1
        ∧ deny_countries(lc(lingua?.country())) ≠ 1 ⟹ result! = 0
    ──────────────────────────────────────────────────────────────────

=head1 LICENSE AND COPYRIGHT

Copyright 2017-2026 Nigel Horne.

Usage is subject to the GPL2 licence terms.
If you use it,
please let me know.

=cut

1;
