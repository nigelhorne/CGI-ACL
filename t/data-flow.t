#!/usr/bin/env perl
# data-flow.t - define/use/kill tests for the data and resources of CGI::ACL.
#
# DU MAP (D = defined, U = used, K = killed)
#
# Object state
#   allowed_ips      D: new() (copied from the caller by _normalise), allow_ip()
#                    U: all_denied() exact match, _cidrlist build
#                    K: clone gets its own copy; dies with the object
#   deny_countries,  D: new() (copied), deny_country(), allow_country(),
#   allow_countries     deny_all_countries()
#                    U: all_denied() guard and country check
#                    K: with the object
#   deny_cloud       D: new(), deny_cloud()     U: all_denied()
#   dns_timeout      D: new()                   U: _verified_rdns
#   _cidrlist        D: all_denied() (lazily, from allowed_ips)
#                    U: cidrlookup
#                    K: allow_ip(), clone
#   _cloud_cache     D: all_denied() after a lookup which did not die
#                    U: all_denied() while it has not expired
#                    K: purged after expiry by a later lookup, clone
#   _cloud_purge     D: at each purge    U: before the next    K: clone
#
# Locals of all_denied() and the lookup
#   raw, addr        D: from REMOTE_ADDR, once   U: every later check
#   is_cloud,        D: cache hit or _is_cloud_host   U: cache store, verdict
#   dns_error
#   country          D: lingua->country(), once  U: both country lists
#   hostname         D: _reverse_lookup          U: _rdns_forward, patterns
#   forward_ips      D: _rdns_forward            U: compared with canonical
#
# Resources
#   DNS socket       open and use: _query        K: when the resolver is freed
#   alarm timer      D: _verified_rdns           K: caller's value put back
#                    (put back twice on purpose, to close a race)
#   $SIG{ALRM},      D: _verified_rdns (local)   K: end of scope
#   $SIG{__DIE__}
#   files            CGI::ACL opens and writes none.  Config files are read by
#                    Object::Configure.  There is nothing to lock, so there are
#                    no flock() tests.

use strict;
use warnings;

# Lets a test move the clock on to expire the DNS cache.  Must be in place
# before CGI::ACL is compiled
our $clock_offset = 0;
BEGIN { *CORE::GLOBAL::time = sub () { CORE::time() + ($main::clock_offset || 0) } }

use Test::Most;
use Test::Mockingbird;
use Test::Returns;
use Errno qw(EACCES EPERM);
use File::Spec;
use File::Temp qw(tempdir);
use IO::Socket::INET;
use Net::DNS;
use Readonly;
use Scalar::Util qw(refaddr);

# Keep the tester's own configuration files and variables out of the objects
BEGIN {
	$ENV{'HOME'} = File::Temp::tempdir(CLEANUP => 1);
	delete @ENV{ 'XDG_CONFIG_HOME', grep { /\ACGI__ACL__/ } keys %ENV };
}

use CGI::ACL;

# RFC 5737 / RFC 3849 documentation addresses
Readonly my %config => (
	ip          => '203.0.113.5',
	ip_2        => '198.51.100.1',
	ip_3        => '192.0.2.77',
	cidr        => '192.0.2.0/24',
	ipv6        => '2001:db8::1',
	cloud_host  => 'ec2-203-0-113-5.compute-1.amazonaws.com',
	cache_ttl   => 300,
	dns_timeout => 1,
	own_alarm   => 60,
	lookups     => 5,
);

Readonly my $FLAG => { type => 'integer', min => 0, max => 1 };

{
	package Test::FlowLingua;

	# country() runs the callback first, so a test can change the world
	# between the address check and the country check
	sub new { my ($class, $country, $hook) = @_; return bless { country => $country, hook => $hook }, $class }
	sub country { my $self = shift; $self->{'hook'}->() if($self->{'hook'}); return $self->{'country'} }
}

sub lingua { return Test::FlowLingua->new(@_) }

sub denied_at {
	my ($acl, $address, @args) = @_;

	local $ENV{'REMOTE_ADDR'} = $address;
	return $acl->all_denied(@args);
}

# The descriptors this process holds, or nothing where that can't be known
sub open_descriptors {
	opendir(my $dh, '/proc/self/fd') or return;
	my @fds = grep { /\A[0-9]+\z/ } readdir($dh);
	closedir($dh);
	return scalar(@fds);
}

sub write_file {
	my ($path, $content) = @_;

	open(my $fh, '>', $path) or die "$path: $!";
	print {$fh} $content;
	close($fh) or die "$path: $!";
	return $path;
}

# -- Data owned by the caller ------------------------------------------------

subtest 'new(): the lists are copied, so nothing flows back to the caller' => sub {
	my %addresses = ($config{ip} => 1);
	my %denied = (cn => 1);
	my %allowed = (gb => 1);
	my $acl = CGI::ACL->new(allowed_ips => \%addresses, deny_countries => \%denied, allow_countries => \%allowed);

	$acl->allow_ip($config{ip_2})->deny_country('ru')->allow_country('us');
	is_deeply(\%addresses, { $config{ip} => 1 }, 'addresses untouched');
	is_deeply(\%denied, { cn => 1 }, 'denied countries untouched');
	is_deeply(\%allowed, { gb => 1 }, 'allowed countries untouched');

	# And the other way: the caller's later changes don't reach the object
	my %list = ($config{ip} => 1);
	my $by_address = CGI::ACL->new(allowed_ips => \%list);
	$list{ $config{ip_3} } = 1;
	is(denied_at($by_address, $config{ip_3}), 1, 'later addition not seen');
};

subtest 'new(): two objects built from one hash are independent' => sub {
	my %shared = ($config{ip} => 1);
	my $first = CGI::ACL->new(allowed_ips => \%shared);
	my $second = CGI::ACL->new(allowed_ips => \%shared);

	$first->allow_ip($config{ip_2});
	is(denied_at($first, $config{ip_2}), 0, 'added to the first');
	is(denied_at($second, $config{ip_2}), 1, 'not to the second');
};

subtest 'clone: neither the original nor an override hash is shared' => sub {
	my %override = (cn => 1);
	my $original = CGI::ACL->new()->allow_ip($config{ip});
	my $clone = $original->new(deny_countries => \%override);

	$clone->allow_ip($config{ip_2})->deny_country('ru');
	is_deeply(\%override, { cn => 1 }, 'override untouched');
	is(denied_at($original, $config{ip_2}), 1, 'original unchanged');
	ok(!$original->{'deny_countries'}, 'original gained no countries');
};

subtest 'setters: a list argument is read, not kept or changed' => sub {
	my @codes = ('CN,RU', undef, 'KP');
	my $acl = CGI::ACL->new()->deny_country(\@codes);

	is_deeply(\@codes, [ 'CN,RU', undef, 'KP' ], 'list untouched');
	push @codes, 'GB';
	is(denied_at($acl, $config{ip}, lingua => lingua('gb')), 0, 'later addition not seen');
};

# all_denied() may clear $@ (the 0.10 regression tests require it), but an
# error of its own must never be left there
subtest 'public methods leak no error into $@, and leave $_ alone' => sub {
	my %calls = (
		'new'                => sub { CGI::ACL->new() },
		'clone'              => sub { CGI::ACL->new()->new() },
		'allow_ip'           => sub { CGI::ACL->new()->allow_ip($config{ip}) },
		'deny_country'       => sub { CGI::ACL->new()->deny_country('cn') },
		'allow_country'      => sub { CGI::ACL->new()->allow_country('gb') },
		'deny_all_countries' => sub { CGI::ACL->new()->deny_all_countries() },
		'deny_cloud'         => sub { CGI::ACL->new()->deny_cloud() },
		'all_denied, open'   => sub { CGI::ACL->new()->all_denied() },
		'all_denied, CIDR'   => sub { denied_at(CGI::ACL->new()->allow_ip($config{cidr}), $config{ip_3}) },
		'all_denied, cloud'  => sub {
			my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { return $config{cloud_host} });
			denied_at(CGI::ACL->new()->deny_cloud(), $config{ip});
		},
		'all_denied, DNS failure' => sub {
			my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { die "DNS failure: x\n" });
			denied_at(CGI::ACL->new()->deny_cloud(), $config{ip});
		},
		'all_denied, country' => sub { denied_at(CGI::ACL->new()->deny_country('cn'), $config{ip}, lingua => lingua('gb')) },
		'all_denied, lingua dies' => sub {
			denied_at(CGI::ACL->new()->deny_country('cn'), $config{ip}, lingua => lingua('gb', sub { die "boom\n" }));
		},
	);

	for my $name (sort keys %calls) {
		my @list = ('kept');
		for (@list) {
			undef $@;
			$calls{$name}->();
			ok(!$@, "$name: \$\@");
			is($_, 'kept', "$name: \$_");
		}
		undef $@;
	}
};

# -- Lifetimes of the object's own data --------------------------------------

subtest '_cidrlist: built on first use, killed by allow_ip() and by cloning' => sub {
	my $acl = CGI::ACL->new()->allow_ip($config{cidr});

	ok(!exists($acl->{'_cidrlist'}), 'not yet defined');
	is(denied_at($acl, $config{ip_3}), 0, 'used');
	my $built = refaddr($acl->{'_cidrlist'});
	ok($built, 'defined');
	denied_at($acl, $config{ip_3});
	is(refaddr($acl->{'_cidrlist'}), $built, 'reused, not rebuilt');

	ok(!exists($acl->new()->{'_cidrlist'}), 'clone starts without it');
	$acl->allow_ip("$config{ip_2}/32");
	ok(!exists($acl->{'_cidrlist'}), 'killed by a new entry');
	is(denied_at($acl, $config{ip_2}), 0, 'rebuilt with the new entry');
};

subtest '_cloud_cache: defined by a lookup, used until it expires' => sub {
	local $clock_offset = 0;
	my @answers = ($config{cloud_host}, undef);
	my $lookups = 0;
	my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { return $answers[$lookups++] });
	my $acl = CGI::ACL->new()->deny_cloud();

	is(denied_at($acl, $config{ip}), 1, 'looked up');
	is(denied_at($acl, $config{ip}), 1, 'cached');
	is($lookups, 1, 'one lookup');
	ok(!exists($acl->new()->{'_cloud_cache'}), 'clone starts without it');

	$clock_offset = $config{cache_ttl} + 1;
	my $verdict = denied_at($acl, $config{ip});
	returns_ok($verdict, $FLAG, 'a flag');
	is($verdict, 0, 'stale verdict replaced');
	is($lookups, 2, 'looked up again');
};

# Expired entries are removed at most once in each lifetime, so one can stay
# for up to two lifetimes, but no longer while lookups go on
subtest '_cloud_cache: expired entries are killed by a later lookup' => sub {
	local $clock_offset = 0;
	my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { return });
	my $acl = CGI::ACL->new()->deny_cloud();
	my $cached = sub { return [ sort keys %{ $acl->{'_cloud_cache'} } ] };

	denied_at($acl, $config{ip});
	$clock_offset = $config{cache_ttl} / 2;
	denied_at($acl, $config{ip_2});
	is_deeply($cached->(), [ sort $config{ip}, $config{ip_2} ], 'both held');

	$clock_offset = $config{cache_ttl} + 1;
	denied_at($acl, $config{ip_3});
	is_deeply($cached->(), [ sort $config{ip_2}, $config{ip_3} ], 'only the expired one went');

	$clock_offset = 3 * $config{cache_ttl};
	denied_at($acl, $config{ipv6});
	is_deeply($cached->(), [ $config{ipv6} ], 'the rest went later');
};

subtest '_cloud_cache: a lookup which died defines nothing' => sub {
	my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { die "DNS failure: x\n" });
	my $acl = CGI::ACL->new()->deny_cloud();

	denied_at($acl, $config{ip});
	ok(!$acl->{'_cloud_cache'}, 'no entry');
};

# -- Time of check to time of use --------------------------------------------

subtest 'REMOTE_ADDR is read once: a change during the checks has no effect' => sub {
	my $acl = CGI::ACL->new()->deny_cloud()->allow_ip($config{ip});
	my @looked_up;
	my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub {
		push @looked_up, $_[0];
		$ENV{'REMOTE_ADDR'} = $config{ip};	## no critic (RequireLocalizedPunctuationVars)
		return;
	});

	is(denied_at($acl, $config{ip_2}), 1, 'judged on the address which was checked');
	is_deeply(\@looked_up, [ $config{ip_2} ], 'and which was looked up');
};

subtest 'rules added while a lookup is in progress are honoured' => sub {
	my $acl = CGI::ACL->new()->deny_cloud()->allow_ip($config{cidr});
	is(denied_at($acl, $config{ip_3}), 0, '_cidrlist is now built');

	my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { $acl->allow_ip("$config{ip_2}/32"); return });
	is(denied_at($acl, $config{ip_2}), 0, 'the stale _cidrlist was not used');
};

subtest 'config file removed after the caller checked it: new() croaks' => sub {
	my $file = write_file(File::Spec->catfile(tempdir(CLEANUP => 1), 'acl.yml'), "---\ndeny_cloud: 1\n");
	ok(-r $file, 'time of check');

	my $configure = \&Object::Configure::configure;
	my $guard = mock_scoped('Object::Configure::configure' => sub {
		unlink($file) or die "$file: $!";	# another process gets in first
		return $configure->(@_);
	});
	throws_ok { CGI::ACL->new(config_file => $file) } qr/acl\.yml/, 'time of use';
};

subtest 'config file made unreadable: never a silently unrestricted object' => sub {
	plan skip_all => 'needs Test::Permissions' unless(eval { require Test::Permissions; 1 });

	my $dir = tempdir(CLEANUP => 1);
	SKIP: {
		Test::Permissions::skip_unless_can_revoke('read', 1, $dir);
		my $file = write_file(File::Spec->catfile($dir, 'acl.yml'), "---\ndeny_cloud: 1\n");
		Test::Permissions::with_revoked(read => $file, sub {
			my @warnings;
			local $SIG{__WARN__} = sub { push @warnings, @_ };
			my $acl = eval { CGI::ACL->new(config_file => $file) };
			ok(!$acl || $acl->{'deny_cloud'} || @warnings, 'refused, restricted or reported');
			diag("error: $@ warnings: @warnings") if($ENV{'TEST_VERBOSE'});
		});
	}
};

subtest 'no file is created, even in directories which refuse it' => sub {
	plan skip_all => 'needs Test::Permissions' unless(eval { require Test::Permissions; 1 });

	my $dir = tempdir(CLEANUP => 1);
	SKIP: {
		Test::Permissions::skip_unless_can_revoke('create', 1, $dir);
		local $ENV{'HOME'} = $dir;
		local $ENV{'TMPDIR'} = $dir;
		my $guard = mock_scoped('CGI::ACL::_verified_rdns' => sub { return });
		Test::Permissions::with_revoked(create => $dir, sub {
			lives_ok {
				my $acl = CGI::ACL->new()->allow_ip($config{cidr})->deny_cloud()->deny_country('cn');
				denied_at($acl, $config{ip}, lingua => lingua('gb'));
			} 'every operation works';
		});
	}
};

# -- Resources ---------------------------------------------------------------

subtest 'DNS sockets, alarm and handlers are released when the server is silent' => sub {
	my $server = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Proto => 'udp')
		or plan skip_all => "no loopback socket: $!";
	my $port = $server->sockport();
	my $resolver_new = Net::DNS::Resolver->can('new');
	my $guard = mock_scoped('Net::DNS::Resolver::new' => sub {
		return $resolver_new->(@_, nameservers => [ '127.0.0.1' ], port => $port);
	});
	my $acl = CGI::ACL->new(dns_timeout => $config{dns_timeout})->deny_cloud();

	denied_at($acl, $config{ip});	# loads whatever Net::DNS loads on first use
	my $before = open_descriptors();
	my $handler = sub { };
	local $SIG{'ALRM'} = $handler;
	local $SIG{'__DIE__'} = $handler;
	my $can_alarm = ($^O ne 'MSWin32');
	alarm($config{own_alarm}) if($can_alarm);

	is(denied_at($acl, $config{ip_2}), 0, 'timed out');

	my $left = $can_alarm ? alarm(0) : 1;
	cmp_ok($left, '>', 0, "the caller's alarm is set again");
	is($SIG{'ALRM'}, $handler, 'ALRM handler restored');
	is($SIG{'__DIE__'}, $handler, '__DIE__ handler restored');
	SKIP: {
		skip('no /proc', 1) unless(defined($before));
		is(open_descriptors(), $before, 'no socket left open');
	}
};

subtest 'EACCES and EPERM from the socket: nothing left open, and a retry works' => sub {
	for my $errno (EACCES, EPERM) {
		my $sends = 0;
		my $guard = mock_scoped('Net::DNS::Resolver::Base::send' => sub {
			$sends++;
			local $! = $errno;
			die "send: $!\n";
		});
		my $acl = CGI::ACL->new()->deny_cloud();
		my $before = open_descriptors();

		for (1 .. $config{lookups}) {
			is(denied_at($acl, $config{ip}), 0, 'treated as not cloud');
		}
		is($sends, $config{lookups}, 'nothing cached, so each request retried');
		SKIP: {
			skip('no /proc', 1) unless(defined($before));
			is(open_descriptors(), $before, 'no descriptor left open');
		}
		is(alarm(0), 0, 'no alarm left running') if($^O ne 'MSWin32');
	}
};

# -- Values never defined ----------------------------------------------------

subtest 'no value is used before it is defined' => sub {
	my @warnings;
	local $SIG{__WARN__} = sub { push @warnings, @_ };
	my $guard = mock_scoped('CGI::ACL::_query' => sub { return });

	for my $acl (CGI::ACL->new(), CGI::ACL->new()->deny_cloud(), CGI::ACL->new()->allow_ip($config{ipv6}),
		CGI::ACL->new()->deny_country('cn'), CGI::ACL->new()->allow_country('gb')->deny_cloud()) {
		for my $address (undef, $config{ip}, $config{ipv6}, 'rubbish') {
			local $ENV{'REMOTE_ADDR'} = $address;
			delete $ENV{'REMOTE_ADDR'} unless(defined($address));
			$acl->all_denied(lingua => lingua(undef));
		}
	}
	is_deeply(\@warnings, [], 'no warnings');
};

done_testing();
