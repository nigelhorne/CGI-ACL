#!/usr/bin/env perl
# unit.t - black-box unit tests for the documented public API of CGI::ACL.
#
# Strategy: only public methods are called, and only behaviour stated in the
# POD is asserted.  The DNS is replaced by a fake Net::DNS resolver which
# answers from the tables below, so that the real reverse lookup and forward
# confirmation code runs without any network traffic.  %ledger lists every
# documented message and return state; each is deleted when it is exercised,
# and the final subtest fails if any remain.

use strict;
use warnings;

# Lets the tests move the clock forward to expire the DNS cache.  Must be in
# place before CGI::ACL is compiled
our $clock_offset = 0;
BEGIN { *CORE::GLOBAL::time = sub () { CORE::time() + ($main::clock_offset || 0) } }

use Test::Most;
use Test::Mockingbird;
use Test::Returns;
use Errno qw(ENOENT);
use File::Spec;
use File::Temp qw(tempdir);
use Net::DNS;
use Readonly;
use Scalar::Util qw(refaddr);

# Keep the tester's own configuration files and variables out of the objects
BEGIN {
	$ENV{'HOME'} = File::Temp::tempdir(CLEANUP => 1);
	delete @ENV{ 'XDG_CONFIG_HOME', grep { /\ACGI__ACL__/ } keys %ENV };
}

BEGIN { use_ok('CGI::ACL') }

# -- Constants ---------------------------------------------------------------

# RFC 5737 / RFC 3849 documentation addresses
Readonly my %config => (
	safe_ip      => '203.0.113.5',
	safe_ip_2    => '198.51.100.1',
	cidr         => '192.0.2.0/24',
	cidr_inside  => '192.0.2.42',
	cidr_outside => '192.0.3.1',
	loopback     => '127.0.0.1',
	ipv6         => '2001:db8::1',
	ipv6_2       => '2001:db8::2',
	ipv6_cidr    => '2001:db8:1::/48',
	ipv6_inside  => '2001:db8:1::9',
	cloud_ip     => '203.0.113.10',
	cloud_ipv6   => '2001:db8::10',
	cloud_host   => 'ec2-203-0-113-10.compute-1.amazonaws.com',
	cache_ttl    => 300,	# LIMITATIONS: $CLOUD_CACHE_TTL
	dns_timeout  => 2,	# new(): default for dns_timeout
	long_input   => 100,
	shown_chars  => 60,	# allow_ip(): length kept in the warning
);

Readonly my $OBJECT => { type => 'object', isa => 'CGI::ACL' };
Readonly my $FLAG => { type => 'integer', min => 0, max => 1 };

# One hostname for each provider which deny_cloud() says it covers
Readonly my %PROVIDER_HOSTS => (
	'AWS EC2'       => 'ec2-1-2-3-4.eu-west-1.compute.amazonaws.com',
	'Google Cloud'  => '4.3.2.1.bc.googleusercontent.com',
	'Azure'         => 'vm1.westeurope.cloudapp.azure.com',
	'DigitalOcean'  => 'droplet.digitalocean.com',
	'Linode'        => 'li1-2.members.linode.com',
	'Hetzner'       => 'static.4.3.2.1.clients.your-server.de',
	'OVH'           => 'vps-1234.vps.ovh.net',
);

# -- Messages, exactly as documented -----------------------------------------

Readonly my %MESSAGE => (
	new_plain_fn   => 'CGI::ACL: use ->new() not ::new() to instantiate',
	allow_ip_usage => 'Usage: allow_ip($ip_address)',
	deny_usage     => 'Usage: deny_country($country)',
	allow_usage    => 'Usage: allow_country($country)',
	denied_usage   => 'Usage: all_denied($lingua)',
	not_blessed    => 'all_denied: lingua must be a blessed object',
);

# -- API ledger --------------------------------------------------------------

my %ledger = map { $_ => 1 } (
	'msg new: plain function', 'msg new: bad arguments',
	'msg new: bad list', 'msg new: no settings',
	'msg allow_ip: usage', 'msg allow_ip: invalid',
	'msg deny_country: usage', 'msg allow_country: usage',
	'msg all_denied: usage', 'msg all_denied: not blessed',
	'new: object', 'new: clone', 'new: undef',
	'allow_ip: self', 'allow_ip: self on error',
	'deny_country: self', 'deny_country: self on error',
	'allow_country: self', 'allow_country: self on error',
	'deny_cloud: self', 'deny_all_countries: self',
	'all_denied 0: no restrictions', 'all_denied 0: not a cloud host',
	'all_denied 0: exact address', 'all_denied 0: CIDR',
	'all_denied 0: country permitted', 'all_denied 0: country not denied',
	'all_denied 1: bad address', 'all_denied 1: cloud host',
	'all_denied 1: address not listed', 'all_denied 1: country not permitted',
	'all_denied 1: country denied', 'all_denied 1: unknown country',
	'all_denied 1: no lingua', 'all_denied 1: lingua not an object',
);

sub covered {
	for my $key (@_) {
		die "'$key' is not in the ledger" unless(exists($ledger{$key}));
		delete $ledger{$key};
	}
	return;
}

# -- Fake DNS ----------------------------------------------------------------

# %ptr: address => host name.  %forward: host name => [ addresses ].
# %silent: names or addresses whose lookup times out
my (%ptr, %forward, %silent, @queries, @resolver_args);

{
	package Test::FakeResolver;

	sub new { my ($class, %args) = @_; return bless { %args }, $class }
	sub errorstring { return $_[0]->{'error'} }

	sub send {
		my ($self, $name, $type) = @_;

		push @queries, "$type $name";
		if($silent{$name}) {
			$self->{'error'} = 'query timed out';
			return;
		}

		my $reply = Net::DNS::Packet->new($name, $type);
		my @data = ($type eq 'PTR')
			? grep { defined } $ptr{$name}
			: grep { ($type eq 'AAAA') == /:/ } @{ $forward{$name} || [] };
		$reply->push(answer => Net::DNS::RR->new(owner => 'x.example', type => $type,
			($type eq 'PTR') ? (ptrdname => $_) : (address => $_))) for @data;
		return $reply;
	}
}

my $resolver_guard = mock_scoped 'Net::DNS::Resolver::new' => sub {
	my ($class, %args) = @_;
	push @resolver_args, \%args;
	return Test::FakeResolver->new(%args);
};

# Start each DNS scenario from a known state
sub dns {
	my (%records) = @_;

	(%ptr, %forward, %silent, @queries, @resolver_args) = ();
	for my $ip (keys %records) {
		my $host = $records{$ip};
		$ptr{$ip} = $host;
		push @{ $forward{$host} }, $ip;
	}
	return;
}

# -- Helpers -----------------------------------------------------------------

# Minimal stand-in for CGI::Lingua
{
	package Test::UnitLingua;
	sub new     { my ($class, $cc) = @_; return bless { cc => $cc }, $class }
	sub country { return $_[0]->{'cc'} }
}

sub lingua { return Test::UnitLingua->new(@_) }

sub denied_at {
	my ($acl, $addr, @args) = @_;

	local $ENV{'REMOTE_ADDR'} = $addr;
	return $acl->all_denied(@args);
}

# The text of each warning, without the "at FILE line N." which Carp adds
sub warnings_from {
	my ($code) = @_;

	my @warnings;
	local $SIG{__WARN__} = sub {
		my $text = shift;
		$text =~ s/ at \S+ line \d+\.?\n?\z//;
		push @warnings, $text;
	};
	$code->();
	diag(explain(\@warnings)) if($ENV{'TEST_VERBOSE'});
	return \@warnings;
}

# A setter given bad input must warn once with $message and return itself
sub rejects {
	my ($method, $message, $label, @args) = @_;

	my $acl = CGI::ACL->new();
	my $ret;
	is_deeply(warnings_from(sub { $ret = $acl->$method(@args) }), [ $message ],
		"$method($label): warns");
	is(refaddr($ret), refaddr($acl), "$method($label): returns itself");
	return $acl;
}

# ============================================================================
# new()
# ============================================================================

subtest 'new(): returns an unrestricted CGI::ACL object' => sub {
	dns();
	my $acl = CGI::ACL->new();

	returns_ok($acl, $OBJECT, 'an object');
	is(denied_at($acl, $config{safe_ip}), 0, 'which allows everyone');
	is_deeply(\@queries, [], 'without looking anything up');
	covered('new: object');
};

subtest 'new(): accepts public fields in each argument form' => sub {
	# POD EXAMPLE: a pre-seeded allow list
	for my $acl (
		CGI::ACL->new(allowed_ips => { $config{safe_ip} => 1 }),
		CGI::ACL->new({ allowed_ips => { $config{safe_ip} => 1 } }),
	) {
		is(denied_at($acl, $config{safe_ip}), 0, 'seeded address is allowed');
		is(denied_at($acl, $config{safe_ip_2}), 1, 'any other is denied');
	}

	my $acl = CGI::ACL->new(
		deny_countries => { q{*} => 1 },
		allow_countries => { gb => 1 },
	);
	is(denied_at($acl, $config{safe_ip}, lingua => lingua('gb')), 0, 'seeded permit list');
	is(denied_at($acl, $config{safe_ip}, lingua => lingua('us')), 1, 'seeded default deny');
};

subtest 'new(): a clone is independent of its original' => sub {
	my $orig = CGI::ACL->new()->allow_ip($config{safe_ip})->deny_country('cn')->allow_country('gb');
	my $clone = $orig->new();

	returns_ok($clone, $OBJECT, 'clone is an object');
	isnt(refaddr($clone), refaddr($orig), 'a different one');

	$clone->allow_ip($config{safe_ip_2})->deny_country('fr')->allow_country('de');
	is(denied_at($orig, $config{safe_ip_2}, lingua => lingua('cn')), 1,
		'address added to the clone is not allowed by the original');
	is(denied_at($orig, $config{safe_ip_2}, lingua => lingua('fr')), 0,
		'country denied in the clone is not denied by the original');
	is_deeply([ sort keys %{ $orig->{'allow_countries'} } ], [ 'gb' ],
		'permit list of the original is unchanged');
	covered('new: clone');
};

subtest 'new(): a clone takes overrides and starts with no DNS cache' => sub {
	dns($config{safe_ip} => 'host.example.net');
	my $orig = CGI::ACL->new()->deny_cloud();
	is(denied_at($orig, $config{safe_ip}), 0, 'not a cloud host when first seen');

	dns($config{safe_ip} => $config{cloud_host});
	is(denied_at($orig->new(), $config{safe_ip}), 1, 'the clone looks it up again');

	my $cloud = CGI::ACL->new()->new(deny_cloud => 1);
	is(denied_at($cloud, $config{safe_ip}), 1, 'override switches cloud blocking on');
};

subtest 'new(): private keys are never accepted from outside' => sub {
	# POD "Security note": arguments, environment variables and clones
	dns($config{cloud_ip} => $config{cloud_host});
	my %poison = (
		_cloud_cache => { $config{cloud_ip} => { result => 0, expires => ~0 } },
		_cidrlist => [ '0.0.0.0/0' ],
	);

	for my $acl (
		CGI::ACL->new(%poison)->deny_cloud(),
		CGI::ACL->new()->new(%poison)->deny_cloud(),
	) {
		is(denied_at($acl, $config{cloud_ip}), 1, 'forged cache entry is ignored');
		$acl = $acl->new(deny_cloud => 0)->allow_ip($config{safe_ip});
		is(denied_at($acl, $config{safe_ip_2}), 1, 'forged CIDR list is ignored');
	}

	local $ENV{'CGI__ACL___cidrlist'} = '0.0.0.0/0';
	my $acl = CGI::ACL->new()->allow_ip($config{safe_ip});
	is(denied_at($acl, $config{safe_ip_2}), 1, 'nor from the environment');
};

subtest 'new(): fields can come from the environment' => sub {
	dns($config{cloud_ip} => $config{cloud_host});
	local $ENV{'CGI__ACL__deny_cloud'} = 1;

	is(denied_at(CGI::ACL->new(), $config{cloud_ip}), 1, 'CGI__ACL__deny_cloud is honoured');
};

subtest 'new(): dns_timeout limits each lookup' => sub {
	for my $case ([ {}, $config{dns_timeout} ], [ { dns_timeout => 1 }, 1 ]) {
		my ($args, $seconds) = @{$case};
		dns($config{safe_ip} => 'host.example.net');
		denied_at(CGI::ACL->new($args)->deny_cloud(), $config{safe_ip});

		cmp_ok(scalar @resolver_args, '>', 0, 'the resolver was used');
		is_deeply([ grep { $_->{'udp_timeout'} != $seconds || $_->{'tcp_timeout'} != $seconds } @resolver_args ],
			[], "every lookup was limited to $seconds seconds");
	}
};

subtest 'new(): called as a plain function warns and returns undef' => sub {
	for my $case ([ 'no arguments' ], [ 'named pairs', deny_cloud => 1 ], [ 'a hashref', { deny_cloud => 1 } ]) {
		my ($label, @args) = @{$case};
		my $result = 'not set';
		my $warnings;

		lives_ok { $warnings = warnings_from(sub { $result = CGI::ACL::new(@args) }) } "$label: lives";
		is_deeply($warnings, [ $MESSAGE{new_plain_fn} ], "$label: warns");
		is($result, undef, "$label: returns undef");
	}
	covered('msg new: plain function', 'new: undef');
};

subtest 'new(): arguments which cannot be parsed are fatal' => sub {
	throws_ok { CGI::ACL->new('junk') } qr/\AUsage: /, 'a lone scalar croaks';
	covered('msg new: bad arguments');
};

subtest 'new(): each list may be a string or an array' => sub {
	for my $value ($config{safe_ip}, "$config{safe_ip}, $config{cidr}", [ $config{safe_ip} ]) {
		my $acl = CGI::ACL->new(allowed_ips => $value);
		is(denied_at($acl, $config{safe_ip}), 0, 'listed address');
		is(denied_at($acl, $config{safe_ip_2}), 1, 'other address');
	}
	is(denied_at(CGI::ACL->new(allowed_ips => ''), $config{safe_ip}), 1, 'an empty list admits nobody');
	is(denied_at(CGI::ACL->new(deny_countries => ''), $config{safe_ip}), 0,
		'an empty country list denies nobody');

	throws_ok { CGI::ACL->new(deny_countries => \'cn') }
		qr/\ACGI::ACL: deny_countries must be a string, an array or a hash reference/,
		'anything else croaks';
	covered('msg new: bad list');
};

subtest 'new(): croaks if Object::Configure returns no settings' => sub {
	my $guard = mock_scoped 'Object::Configure::configure' => sub { return };
	throws_ok { CGI::ACL->new() }
		qr/\ACGI::ACL: Object::Configure returned no settings/, 'no unrestricted object';
	covered('msg new: no settings');
};

subtest 'new(): a missing config_file is fatal' => sub {
	my $missing = File::Spec->catfile(tempdir(CLEANUP => 1), 'nonexistent.conf');
	local $! = ENOENT;
	my $reason = "$!";

	throws_ok { CGI::ACL->new(config_file => $missing) } qr/\Q$reason\E/,
		'the system error is reported';
};

# ============================================================================
# allow_ip()
# ============================================================================

subtest 'allow_ip(): permits exactly what was listed, in each argument form' => sub {
	for my $args ([ $config{safe_ip} ], [ ip => $config{safe_ip} ], [ { ip => $config{safe_ip} } ]) {
		my $acl = CGI::ACL->new();
		my $ret = $acl->allow_ip(@{$args});

		is(refaddr($ret), refaddr($acl), 'returns itself');
		returns_ok($ret, $OBJECT, 'an object');
		is(denied_at($acl, $config{safe_ip}), 0, 'listed address allowed');
		is(denied_at($acl, $config{safe_ip_2}), 1, 'other address denied');
	}
	covered('allow_ip: self');
};

subtest 'allow_ip(): accepts IPv6 addresses and CIDR blocks of both families' => sub {
	my $acl = CGI::ACL->new()
		->allow_ip($config{cidr})
		->allow_ip($config{ipv6})
		->allow_ip($config{ipv6_cidr});

	is(denied_at($acl, $config{cidr_inside}), 0, 'inside the IPv4 block');
	is(denied_at($acl, $config{cidr_outside}), 1, 'outside the IPv4 block');
	is(denied_at($acl, $config{ipv6}), 0, 'the IPv6 address');
	is(denied_at($acl, $config{ipv6_2}), 1, 'another IPv6 address');
	is(denied_at($acl, $config{ipv6_inside}), 0, 'inside the IPv6 block');
};

subtest 'allow_ip(): the widest prefixes are valid' => sub {
	for my $block ('0.0.0.0/0', "$config{safe_ip}/32", "$config{ipv6}/128") {
		is_deeply(warnings_from(sub { CGI::ACL->new()->allow_ip($block) }), [], "$block is accepted");
	}
};

subtest 'allow_ip(): takes effect after all_denied() has been called' => sub {
	# POD SIDE EFFECTS: a valid call invalidates the CIDR lookup cache
	my $acl = CGI::ACL->new()->allow_ip($config{safe_ip});
	is(denied_at($acl, $config{cidr_inside}), 1, 'denied before');

	$acl->allow_ip($config{cidr});
	is(denied_at($acl, $config{cidr_inside}), 0, 'allowed afterwards');
};

subtest 'allow_ip(): a missing or wrong argument warns' => sub {
	rejects('allow_ip', $MESSAGE{allow_ip_usage}, 'nothing');
	rejects('allow_ip', $MESSAGE{allow_ip_usage}, 'undef', undef);
	rejects('allow_ip', $MESSAGE{allow_ip_usage}, 'an arrayref', [ $config{safe_ip} ]);
	rejects('allow_ip', $MESSAGE{allow_ip_usage}, 'wrong key', address => $config{safe_ip});
	rejects('allow_ip', $MESSAGE{allow_ip_usage}, 'empty hashref', {});
	covered('msg allow_ip: usage', 'allow_ip: self on error');
};

subtest 'allow_ip(): an invalid address or block warns and is not stored' => sub {
	for my $bad (
		'not-an-address', '999.999.999.999', "$config{safe_ip}\n", '/24',
		'192.0.2.0/33', '192.0.2.0/99', '192.0.2.0/abc', '192.0.2.0/',
		'192.0.2.0/24/8', '2001:db8::/129',
	) {
		my $acl = rejects('allow_ip',
			"allow_ip: '$bad' is not a valid IP address or CIDR block", $bad, $bad);

		# POD SIDE EFFECTS: fail closed
		is_deeply($acl->{'allowed_ips'}, {}, "$bad: nothing stored");
		is(denied_at($acl, $config{safe_ip}), 1, "$bad: everyone is denied");
	}
	covered('msg allow_ip: invalid');
};

subtest 'allow_ip(): a long invalid value is truncated in the warning' => sub {
	my $long = 'x' x $config{long_input};
	my $shown = ('x' x $config{shown_chars}) . '...';

	rejects('allow_ip', "allow_ip: '$shown' is not a valid IP address or CIDR block",
		'long string', $long);
};

# ============================================================================
# deny_country() and allow_country()
# ============================================================================

subtest 'deny_country(): each argument form, ignoring case' => sub {
	for my $args ([ 'CN' ], [ 'cn' ], [ country => 'Cn' ], [ { country => 'CN' } ],
		[ [ 'CN', 'RU' ] ], [ country => [ 'CN', 'RU' ] ]) {
		my $acl = CGI::ACL->new();
		my $ret = $acl->deny_country(@{$args});

		is(refaddr($ret), refaddr($acl), 'returns itself');
		returns_ok($ret, $OBJECT, 'an object');
		is(denied_at($acl, $config{safe_ip}, lingua => lingua($_)), 1, "$_ is denied") for ('cn', 'CN');
		is(denied_at($acl, $config{safe_ip}, lingua => lingua('gb')), 0, 'gb is allowed');
	}

	my $acl = CGI::ACL->new()->deny_country(country => [ 'CN', 'RU' ]);
	is(denied_at($acl, $config{safe_ip}, lingua => lingua('ru')), 1, 'every listed country');
	covered('deny_country: self');
};

subtest 'deny_country("*"): every country is denied' => sub {
	my $acl = CGI::ACL->new()->deny_country(q{*});

	is(denied_at($acl, $config{safe_ip}, lingua => lingua($_)), 1, "$_ denied") for ('gb', 'us');
};

# A string may list several codes, so that 'CN,RU' does not silently match nobody
subtest 'deny_country() and allow_country(): a string may list several codes' => sub {
	for my $list ('CN,RU', 'cn ru', ' CN , RU, ', ['CN,RU']) {
		my $label = ref($list) ? "[ '@{$list}' ]" : "'$list'";
		my $deny = CGI::ACL->new()->deny_country($list);
		my $allow = CGI::ACL->new()->deny_all_countries()->allow_country($list);

		for my $country (qw(CN RU)) {
			is(denied_at($deny, $config{safe_ip}, lingua => lingua($country)), 1, "deny $label: $country");
			is(denied_at($allow, $config{safe_ip}, lingua => lingua($country)), 0, "allow $label: $country");
		}
		is(denied_at($deny, $config{safe_ip}, lingua => lingua('GB')), 0, "deny $label: others pass");
		is(denied_at($allow, $config{safe_ip}, lingua => lingua('GB')), 1, "allow $label: others do not");
	}
};

subtest 'allow_country(): has no effect on its own' => sub {
	my $acl = CGI::ACL->new();
	my $ret = $acl->allow_country('GB');

	is(refaddr($ret), refaddr($acl), 'returns itself');
	returns_ok($ret, $OBJECT, 'an object');
	is_deeply(warnings_from(sub {
		is(denied_at($acl, $config{safe_ip}), 0, 'allowed without a lingua');
		is(denied_at($acl, $config{safe_ip}, lingua => lingua('us')), 0, 'unlisted country allowed');
	}), [], 'and no warning');
	covered('allow_country: self');
};

subtest 'allow_country(): permit list for default deny, in each argument form' => sub {
	for my $args ([ 'GB' ], [ country => 'gb' ], [ { country => 'GB' } ],
		[ [ 'GB', 'US' ] ], [ country => [ 'GB', 'US' ] ]) {
		my $acl = CGI::ACL->new()->deny_country(q{*})->allow_country(@{$args});

		is(denied_at($acl, $config{safe_ip}, lingua => lingua('GB')), 0, 'gb permitted');
		is(denied_at($acl, $config{safe_ip}, lingua => lingua('cn')), 1, 'cn denied');
	}
};

subtest 'country setters: an empty list changes nothing and undef is skipped' => sub {
	my $acl = CGI::ACL->new();

	is_deeply(warnings_from(sub { $acl->deny_country([])->allow_country([]) }), [], 'no warning');
	is(denied_at($acl, $config{safe_ip}), 0, 'still unrestricted');

	is_deeply(warnings_from(sub { $acl->deny_country([ undef, 'cn' ]) }), [], 'undef is silent');
	is_deeply([ keys %{ $acl->{'deny_countries'} } ], [ 'cn' ], 'and not stored');
};

subtest 'country setters: a missing or wrong argument warns' => sub {
	for my $case (
		[ 'deny_country', $MESSAGE{deny_usage} ],
		[ 'allow_country', $MESSAGE{allow_usage} ],
	) {
		my ($method, $message) = @{$case};

		rejects($method, $message, 'nothing');
		rejects($method, $message, 'undef', undef);
		rejects($method, $message, 'a scalar ref', \'gb');
		rejects($method, $message, 'a code ref', sub {});
		rejects($method, $message, 'wrong key', nation => 'gb');
		covered("msg $method: usage", "$method: self on error");
	}
};

# ============================================================================
# deny_cloud()
# ============================================================================

subtest 'deny_cloud(): returns itself, silently' => sub {
	my $acl = CGI::ACL->new();
	my $ret;

	is_deeply(warnings_from(sub { $ret = $acl->deny_cloud() }), [], 'no message');
	is(refaddr($ret), refaddr($acl), 'returns itself');
	returns_ok($ret, $OBJECT, 'an object');
	covered('deny_cloud: self');
};

subtest 'deny_cloud(): denies every covered provider' => sub {
	for my $provider (sort keys %PROVIDER_HOSTS) {
		dns($config{safe_ip} => $PROVIDER_HOSTS{$provider});
		is(denied_at(CGI::ACL->new()->deny_cloud(), $config{safe_ip}), 1, "$provider is denied");
	}
};

subtest 'deny_cloud(): applies to IPv6 clients' => sub {
	dns($config{cloud_ipv6} => $config{cloud_host});

	is(denied_at(CGI::ACL->new()->deny_cloud(), $config{cloud_ipv6}), 1, 'IPv6 cloud host denied');
};

subtest 'deny_cloud(): takes precedence over allow_ip()' => sub {
	dns($config{cloud_ip} => $config{cloud_host});
	my $acl = CGI::ACL->new()->deny_cloud()->allow_ip($config{cloud_ip});

	is(denied_at($acl, $config{cloud_ip}), 1, 'listed cloud address is still denied');
	covered('all_denied 1: cloud host');
};

subtest 'deny_cloud(): an unconfirmed or missing name is not a cloud host' => sub {
	# A spoofed reverse record: the name does not point back at the client
	dns();
	$ptr{ $config{safe_ip} } = $config{cloud_host};
	$forward{ $config{cloud_host} } = [ $config{cloud_ip} ];
	is(denied_at(CGI::ACL->new()->deny_cloud(), $config{safe_ip}), 0, 'spoofed name allowed');

	dns();
	is(denied_at(CGI::ACL->new()->deny_cloud(), $config{safe_ip}), 0, 'no name, allowed');

	dns($config{safe_ip} => 'www.example.com');
	is(denied_at(CGI::ACL->new()->deny_cloud(), $config{safe_ip}), 0, 'other name allowed');
	covered('all_denied 0: not a cloud host');
};

subtest 'deny_cloud(): other rules still apply to a non-cloud host' => sub {
	dns();
	my $acl = CGI::ACL->new()->deny_cloud()->allow_ip($config{safe_ip});

	is(denied_at($acl, $config{safe_ip}), 0, 'listed address allowed');
	is(denied_at($acl, $config{safe_ip_2}), 1, 'unlisted address denied');
};

subtest 'deny_cloud(): answers are cached for a limited time' => sub {
	dns($config{safe_ip} => 'host.example.net');
	my $acl = CGI::ACL->new()->deny_cloud();
	is(denied_at($acl, $config{safe_ip}), 0, 'first lookup');
	my $asked = @queries;
	cmp_ok($asked, '>', 0, 'the DNS was asked');

	is(denied_at($acl, $config{safe_ip}), 0, 'second call');
	is(scalar @queries, $asked, 'was answered from the cache');

	$ptr{ $config{safe_ip} } = $config{cloud_host};
	$forward{ $config{cloud_host} } = [ $config{safe_ip} ];
	local $clock_offset = $config{cache_ttl} + 1;
	is(denied_at($acl, $config{safe_ip}), 1, 'after the TTL it is looked up again');
};

subtest 'deny_cloud(): a timeout allows the client and is not cached' => sub {
	# Either lookup may be the one which times out
	for my $slow ($config{safe_ip}, $config{cloud_host}) {
		dns($config{safe_ip} => $config{cloud_host});
		$silent{$slow} = 1;
		my $acl = CGI::ACL->new()->deny_cloud();

		is(denied_at($acl, $config{safe_ip}), 0, "no answer for $slow: treated as not cloud");
		delete $silent{$slow};
		is(denied_at($acl, $config{safe_ip}), 1, 'looked up again by the next call');
	}
};

subtest 'deny_cloud(): local addresses are never looked up' => sub {
	dns();
	for my $addr ($config{loopback}, '10.1.2.3', '192.168.1.1', '::1') {
		is(denied_at(CGI::ACL->new()->deny_cloud(), $addr), 0, "$addr allowed");
	}
	is_deeply(\@queries, [], 'with no DNS queries');
};

# ============================================================================
# deny_all_countries()
# ============================================================================

subtest 'deny_all_countries(): default deny, whatever the order of calls' => sub {
	my $acl = CGI::ACL->new();
	my $ret;

	is_deeply(warnings_from(sub { $ret = $acl->deny_all_countries() }), [], 'no message');
	is(refaddr($ret), refaddr($acl), 'returns itself');
	returns_ok($ret, $OBJECT, 'an object');

	for my $policy (
		CGI::ACL->new()->deny_all_countries()->allow_country('GB'),
		CGI::ACL->new()->allow_country('GB')->deny_all_countries(),
	) {
		is(denied_at($policy, $config{safe_ip}, lingua => lingua('gb')), 0, 'permitted country');
		is(denied_at($policy, $config{safe_ip}, lingua => lingua('cn')), 1, 'any other');
	}
	covered('deny_all_countries: self');
};

# ============================================================================
# all_denied()
# ============================================================================

subtest 'all_denied(): with no restrictions everyone is allowed' => sub {
	# Evaluation order 1: even a bad address is not looked at
	for my $addr ($config{safe_ip}, 'rubbish') {
		my $result = denied_at(CGI::ACL->new(), $addr);
		is($result, 0, "$addr allowed");
		returns_ok($result, $FLAG, '0 or 1');
	}
	covered('all_denied 0: no restrictions');
};

subtest 'all_denied(): a missing or malformed address is denied' => sub {
	my $acl = CGI::ACL->new()->allow_ip('0.0.0.0/0');

	for my $addr ('', '0', 'not-an-ip', '999.999.999.999', "$config{safe_ip}\n",
		" $config{safe_ip}", "$config{safe_ip}; id") {
		is(denied_at($acl, $addr), 1, "'$addr' denied");
	}
	covered('all_denied 1: bad address');
};

subtest 'all_denied(): REMOTE_ADDR defaults to the loopback address' => sub {
	delete local $ENV{'REMOTE_ADDR'};

	is(CGI::ACL->new()->allow_ip($config{loopback})->all_denied(), 0, 'loopback listed');
	is(CGI::ACL->new()->allow_ip($config{safe_ip})->all_denied(), 1,
		'COMMON PITFALLS: localhost is not automatically allowed');
};

subtest 'all_denied(): address list results' => sub {
	my $acl = CGI::ACL->new()->allow_ip($config{safe_ip})->allow_ip($config{cidr});

	my $result = denied_at($acl, $config{safe_ip});
	is($result, 0, 'exact match');
	returns_ok($result, $FLAG, '0 or 1');
	is(denied_at($acl, $config{cidr_inside}), 0, 'CIDR match');
	$result = denied_at($acl, $config{safe_ip_2});
	is($result, 1, 'no match');
	returns_ok($result, $FLAG, '0 or 1');
	covered('all_denied 0: exact address', 'all_denied 0: CIDR', 'all_denied 1: address not listed');
};

subtest 'all_denied(): country results' => sub {
	my $permit = CGI::ACL->new()->deny_all_countries()->allow_country('gb');
	my $block = CGI::ACL->new()->deny_country('cn');
	local $ENV{'REMOTE_ADDR'} = $config{safe_ip};

	is($permit->all_denied(lingua => lingua('gb')), 0, 'permitted');
	is($permit->all_denied(lingua => lingua('us')), 1, 'not permitted');
	is($block->all_denied(lingua => lingua('cn')), 1, 'denied');
	is($block->all_denied(lingua => lingua('gb')), 0, 'not denied');
	covered('all_denied 0: country permitted', 'all_denied 1: country not permitted',
		'all_denied 1: country denied', 'all_denied 0: country not denied');
};

subtest 'all_denied(): lingua may be named, positional or in a hashref' => sub {
	my $acl = CGI::ACL->new()->deny_country('cn');
	local $ENV{'REMOTE_ADDR'} = $config{safe_ip};

	for my $args ([ lingua => lingua('gb') ], [ lingua('gb') ], [ { lingua => lingua('gb') } ]) {
		is($acl->all_denied(@{$args}), 0, 'accepted');
	}
};

subtest 'all_denied(): an unknown country is denied' => sub {
	{
		package Test::DyingLingua;
		sub new { return bless {}, shift }
		sub country { die "no database\n" }

		package Test::NoCountry;
		sub new { return bless {}, shift }
	}
	my $acl = CGI::ACL->new()->deny_country('cn');

	is(denied_at($acl, $config{safe_ip}, lingua => lingua($_)), 1,
		'country ' . (defined($_) ? "'$_'" : 'undef')) for (undef, '', '0');
	is(denied_at($acl, $config{safe_ip}, lingua => Test::DyingLingua->new()), 1, 'country() dies');
	is(denied_at($acl, $config{safe_ip}, lingua => Test::NoCountry->new()), 1, 'no country()');
	covered('all_denied 1: unknown country');
};

subtest 'all_denied(): country rules without a lingua warn and deny' => sub {
	my $result;
	for my $acl (CGI::ACL->new()->deny_country('cn'), CGI::ACL->new()->deny_all_countries()) {
		is_deeply(warnings_from(sub { $result = denied_at($acl, $config{safe_ip}) }),
			[ $MESSAGE{denied_usage} ], 'warns');
		is($result, 1, 'denies');
	}
	covered('msg all_denied: usage', 'all_denied 1: no lingua');
};

subtest 'all_denied(): a lingua which is not an object warns and denies' => sub {
	my $acl = CGI::ACL->new()->deny_country('cn');

	for my $bad ('a string', {}, []) {
		my $result;
		is_deeply(warnings_from(sub { $result = denied_at($acl, $config{safe_ip}, lingua => $bad) }),
			[ $MESSAGE{not_blessed} ], 'warns');
		is($result, 1, 'denies');
	}
	covered('msg all_denied: not blessed', 'all_denied 1: lingua not an object');
};

subtest 'all_denied(): a listed address is allowed before the country is checked' => sub {
	my $acl = CGI::ACL->new()->allow_ip($config{safe_ip})->deny_country('us');

	is(denied_at($acl, $config{safe_ip}, lingua => lingua('us')), 0, 'allowed');
};

# ============================================================================
# Global state
# ============================================================================

subtest 'public methods leave $_ and $! alone' => sub {
	dns($config{safe_ip} => 'host.example.net');
	local $ENV{'REMOTE_ADDR'} = $config{safe_ip};

	local $_ = 'sentinel';
	local $! = ENOENT;
	my $errno = $! + 0;

	my $acl = CGI::ACL->new();
	$acl->allow_ip($config{safe_ip_2})->deny_country('cn')->allow_country('gb');
	$acl->deny_all_countries()->deny_cloud();
	my $result = $acl->all_denied(lingua => lingua('gb'));

	is($! + 0, $errno, '$! is unchanged');
	is($_, 'sentinel', '$_ is unchanged');
	is($result, 0, 'and the call worked');
};

subtest 'all_denied(): no internal error is left in $@' => sub {
	dns($config{safe_ip} => 'host.example.net');
	$silent{ $config{safe_ip} } = 1;

	for my $case (
		[ 'DNS timeout', CGI::ACL->new()->deny_cloud() ],
		[ 'lingua which dies', CGI::ACL->new()->deny_country('cn') ],
	) {
		my ($label, $acl) = @{$case};
		local $@ = '';
		denied_at($acl, $config{safe_ip}, lingua => Test::DyingLingua->new());
		ok(!$@, $label);
	}
};

subtest 'all_denied(): a DNS timeout does not disturb caller hooks or alarm()' => sub {
	dns($config{safe_ip} => 'host.example.net');
	$silent{ $config{safe_ip} } = 1;

	my @hooked;
	local $SIG{__DIE__} = sub { push @hooked, @_ };
	my $can_alarm = ($^O ne 'MSWin32');
	alarm(30) if($can_alarm);

	denied_at(CGI::ACL->new()->deny_cloud(), $config{safe_ip});

	my $remaining = $can_alarm ? alarm(0) : 1;
	cmp_ok($remaining, '>', 0, "the caller's alarm is still set");
	is_deeply(\@hooked, [], 'the __DIE__ hook was not called');
};

# ============================================================================
# Ledger
# ============================================================================

subtest 'API ledger: every documented message and result was exercised' => sub {
	is_deeply([ sort keys %ledger ], [], 'nothing is left');
};

done_testing();
