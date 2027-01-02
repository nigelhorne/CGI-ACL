#!/usr/bin/env perl
# integration.t - black-box, end-to-end tests of CGI::ACL workflows
#
# Only public methods are called.  Nothing inside CGI::ACL is mocked: DNS
# traffic is real Net::DNS traffic, sent to a small name server which this
# test forks on the loopback interface, so that answers, outages and rubbish
# can be served on demand.  Spies record what is passed to other modules.

use strict;
use warnings;

use Test::Most;
use Test::Mockingbird;
use Test::Returns;
use Test::Without::Module ();
use File::Spec;
use File::Temp qw(tempdir);
use IO::Socket::INET;
use IPC::System::Simple qw(capturex);
use Net::DNS;
use Readonly;
use Scalar::Util qw(refaddr);
use Time::HiRes qw(time sleep);

# Keep the tester's own configuration files and variables out of the objects
BEGIN {
	$ENV{'HOME'} = File::Temp::tempdir(CLEANUP => 1);
	delete @ENV{ 'XDG_CONFIG_HOME', grep { /\ACGI__ACL__/ } keys %ENV };
}

BEGIN {
	use_ok('CGI::ACL') or BAIL_OUT('CGI::ACL failed to load');
	use_ok('Object::Configure') or BAIL_OUT('Object::Configure failed to load');
}

# Both need Perl 5.26, so what uses them is skipped without them
my $have_lingua = eval { require CGI::Lingua; 1 };
my $have_permissions = eval { require Test::Permissions; 1 };

# -- Configuration -----------------------------------------------------------

Readonly my %config => (
	# RFC 5737 / RFC 3849 documentation addresses
	client       => '203.0.113.5',
	client_2     => '198.51.100.1',
	cidr         => '192.0.2.0/24',
	cidr_inside  => '192.0.2.42',
	cidr_outside => '192.0.3.1',
	loopback     => '127.0.0.1',
	ipv6         => '2001:db8::1',
	ipv6_long    => '2001:0DB8:0:0:0:0:0:1',
	ipv6_cidr    => '2001:db8:1::/48',
	ipv6_inside  => '2001:db8:1::9',

	# Clients whose names the local server knows
	aws          => '203.0.113.10',
	aws_v6       => '2001:db8::10',
	ordinary     => '203.0.113.11',
	spoofed      => '203.0.113.12',

	# Clients whose name server misbehaves
	silent       => '203.0.113.20',
	garbage      => '203.0.113.21',
	servfail     => '203.0.113.22',
	slow         => '203.0.113.23',
	flaky        => '203.0.113.24',
	slow_forward => '203.0.113.25',

	# Real addresses with stable GeoIP registrations
	ip_us        => '130.14.25.184',
	ip_gb        => '212.159.106.41',

	timeout      => 1,	# dns_timeout used against the broken servers
	slack        => 2,	# seconds allowed beyond the timeout on a busy machine

	strict_configure => 0.29,	# first Object::Configure to refuse a damaged file
);

Readonly my $OBJECT => { type => 'object', isa => 'CGI::ACL' };
Readonly my $FLAG => { type => 'integer', min => 0, max => 1 };

# -- Local name server -------------------------------------------------------

# address => [ host name, what to do ]
my %zone = (
	$config{aws}          => [ 'ec2-1.compute-1.amazonaws.com', 'answer' ],
	$config{aws_v6}       => [ 'ec2-6.compute-1.amazonaws.com', 'answer' ],
	$config{ordinary}     => [ 'www.example.net', 'answer' ],
	$config{spoofed}      => [ 'spoof.compute-1.amazonaws.com', 'answer' ],
	$config{silent}       => [ 'silent.compute-1.amazonaws.com', 'silent' ],
	$config{garbage}      => [ 'garbage.compute-1.amazonaws.com', 'garbage' ],
	$config{servfail}     => [ 'servfail.compute-1.amazonaws.com', 'servfail' ],
	$config{slow}         => [ 'slow.compute-1.amazonaws.com', 'slow' ],
	$config{flaky}        => [ 'flaky.compute-1.amazonaws.com', 'flaky' ],
	$config{slow_forward} => [ 'lag.compute-1.amazonaws.com', 'silent forward' ],
);

my ($server_port, $server_pid);
my $parent = $$;

END {
	if($server_pid && ($$ == $parent)) {
		local $?;
		kill 'KILL', $server_pid;
		waitpid $server_pid, 0;
	}
}

# Answer questions until killed
sub serve {
	my ($socket) = @_;

	my (%ptr, %forward, %seen);
	for my $address (keys %zone) {
		my ($host, $mode) = @{ $zone{$address} };
		my $question = Net::DNS::Question->new($address, 'PTR');
		$ptr{ $question->qname() } = [ $host, $mode ];
		# A spoofed name points somewhere other than at its client
		$forward{$host} = [ ($address eq $config{spoofed}) ? $config{ordinary} : $address, $mode ];
	}

	while(defined($socket->recv(my $data, 512))) {
		my $query = Net::DNS::Packet->decode(\$data) or next;
		my ($question) = $query->question();
		my ($name, $type) = ($question->qname(), $question->qtype());
		my $record = ($type eq 'PTR') ? $ptr{$name} : $forward{$name};
		my ($value, $mode) = $record ? @{$record} : (undef, 'answer');

		next if($mode eq 'silent');
		next if(($mode eq 'silent forward') && ($type ne 'PTR'));
		next if(($mode eq 'flaky') && !$seen{"$type $name"}++);
		if($mode eq 'garbage') {
			$socket->send("\x{ff}" x 7);
			next;
		}
		sleep($config{timeout} * 2) if($mode eq 'slow');

		my $reply = $query->reply();
		if($mode eq 'servfail') {
			$reply->header->rcode('SERVFAIL');
		} elsif(defined($value) && (($type eq 'PTR') || (($type eq 'AAAA') == ($value =~ /:/)))) {
			$reply->push(answer => Net::DNS::RR->new(owner => $name, type => $type,
				($type eq 'PTR') ? (ptrdname => $value) : (address => $value)));
		}
		$socket->send($reply->data());
	}
	return;
}

# Each broken mode gets a server of its own, so that a slow or silent answer
# to one question does not delay the next test
sub start_server {
	return if($^O eq 'MSWin32');	# no fork()
	my $socket = IO::Socket::INET->new(LocalAddr => $config{loopback}, Proto => 'udp') or return;
	$server_port = $socket->sockport();
	$server_pid = fork();
	return unless(defined($server_pid));
	unless($server_pid) {
		serve($socket);
		require POSIX;
		POSIX::_exit(0);
	}
	return 1;
}

my $have_dns = start_server();

# Send the module's questions to the local server instead of the real one
my $real_resolver = Net::DNS::Resolver->can('new');
my $resolver_guard = mock_scoped 'Net::DNS::Resolver::new' => sub {
	my ($class, %args) = @_;
	return $real_resolver->($class, %args,
		nameservers => [ $config{loopback} ], port => $server_port || 9);
};

sub needs_dns {
	plan skip_all => 'No local name server (needs fork)' unless($have_dns);
	return;
}

# -- Helpers -----------------------------------------------------------------

# The documented alternative to CGI::Lingua: anything with a country() method
{
	package Test::Lingua;
	sub new     { my ($class, $cc) = @_; return bless { cc => $cc }, $class }
	sub country { return $_[0]->{'cc'} }

	package Test::BrokenLingua;
	sub new     { my ($class, $failure) = @_; return bless { failure => $failure }, $class }
	sub country { die $_[0]->{'failure'} }
}

sub lingua { return Test::Lingua->new(@_) }

sub denied_at {
	my ($acl, $address, @args) = @_;

	local $ENV{'REMOTE_ADDR'} = $address;
	return $acl->all_denied(@args);
}

sub warnings_from {
	my ($code) = @_;

	my @warnings;
	local $SIG{__WARN__} = sub { push @warnings, @_ };
	$code->();
	diag(@warnings) if($ENV{'TEST_VERBOSE'});
	return @warnings;
}

sub write_file {
	my ($path, $content) = @_;

	open(my $fh, '>', $path) or die "$path: $!";
	print {$fh} $content;
	close($fh) or die "$path: $!";
	return $path;
}

# ============================================================================
# Policies built up and used over many requests
# ============================================================================

subtest 'a policy tightens as rules are added to one object' => sub {
	my $acl = new_ok('CGI::ACL');
	returns_ok($acl, $OBJECT, 'an object');
	is(denied_at($acl, $config{client}), 0, 'open to start with');

	$acl->allow_ip($config{cidr});
	is(denied_at($acl, $config{client}), 1, 'closed once a block is listed');
	is(denied_at($acl, $config{cidr_inside}), 0, 'except to that block');

	$acl->allow_ip($config{client});
	is(denied_at($acl, $config{client}), 0, 'a later address takes effect');
	is(denied_at($acl, $config{cidr_inside}), 0, 'and the block is kept');

	# A country rule widens the policy for those not listed by address
	$acl->deny_country('ru');
	is(denied_at($acl, $config{client_2}, lingua => lingua('gb')), 0, 'other countries now pass');
	is(denied_at($acl, $config{client_2}, lingua => lingua('ru')), 1, 'the denied one does not');
	is(denied_at($acl, $config{client}, lingua => lingua('ru')), 0, 'a listed address still does');
};

subtest 'the address list is looked up through Net::CIDR' => sub {
	my $lookup = spy 'Net::CIDR::cidrlookup';
	my $acl = CGI::ACL->new()->allow_ip($config{cidr})->allow_ip($config{ipv6_cidr});

	for my $case ([ cidr_inside => 0 ], [ cidr_outside => 1 ], [ ipv6_inside => 0 ]) {
		my $result = denied_at($acl, $config{ $case->[0] });
		is($result, $case->[1], "$case->[0]: expected result");
		returns_ok($result, $FLAG, '0 or 1');
	}

	my @calls = $lookup->();
	is_deeply([ map { $_->[1] } @calls ], [ @config{qw(cidr_inside cidr_outside ipv6_inside)} ],
		'with each client address');
	is_deeply([ sort @{ $calls[0] }[ 2 .. $#{ $calls[0] } ] ], [ sort @config{qw(cidr ipv6_cidr)} ],
		'and every listed block');
	unmock('Net::CIDR', 'cidrlookup');
};

subtest 'IPv6 addresses match however they are written' => sub {
	for my $pair ([ @config{qw(ipv6 ipv6_long)} ], [ @config{qw(ipv6_long ipv6)} ]) {
		my ($listed, $seen) = @{$pair};
		is(denied_at(CGI::ACL->new()->allow_ip($listed), $seen), 0, "$listed matches $seen");
	}
};

subtest 'independent objects do not interfere' => sub {
	my $office = CGI::ACL->new()->allow_ip($config{client});
	my $partner = CGI::ACL->new()->allow_ip($config{client_2});
	my $local = CGI::ACL->new()->deny_country('cn');
	my $export = CGI::ACL->new()->deny_all_countries()->allow_country('gb');
	my $open = CGI::ACL->new();

	for my $round (1, 2) {
		is(denied_at($office, $config{client}), 0, "$round: office admits its own");
		is(denied_at($office, $config{client_2}), 1, "$round: and not the partner");
		is(denied_at($partner, $config{client_2}), 0, "$round: partner admits its own");
		is(denied_at($partner, $config{client}), 1, "$round: and not the office");
		is(denied_at($local, $config{client}, lingua => lingua('cn')), 1, "$round: cn denied");
		is(denied_at($local, $config{client}, lingua => lingua('fr')), 0, "$round: fr admitted");
		is(denied_at($export, $config{client}, lingua => lingua('gb')), 0, "$round: gb admitted");
		is(denied_at($export, $config{client}, lingua => lingua('fr')), 1, "$round: fr denied");
		is(denied_at($open, $config{client}), 0, "$round: nothing leaks into a new object");

		# Change one between the rounds
		$office->allow_ip($config{cidr});
	}
	is(denied_at($partner, $config{cidr_inside}), 1, 'the partner did not gain the block');
};

subtest 'a base policy cloned for an administration route' => sub {
	my $base = CGI::ACL->new()->deny_all_countries()->allow_country('us');
	is(denied_at($base, $config{client}, lingua => lingua('us')), 0, 'base used first');

	my $admin = $base->new()->allow_ip($config{client_2})->allow_country('gb');
	isnt(refaddr($admin), refaddr($base), 'a separate object');
	returns_ok($admin, $OBJECT, 'an object');

	is(denied_at($admin, $config{client_2}), 0, 'trusted address');
	is(denied_at($admin, $config{client}, lingua => lingua('gb')), 0, 'extra country');
	is(denied_at($admin, $config{client}, lingua => lingua('us')), 0, 'inherited country');
	is(denied_at($base, $config{client_2}, lingua => lingua('fr')), 1, 'base has no trusted address');
	is(denied_at($base, $config{client}, lingua => lingua('gb')), 1, 'base has no extra country');
};

subtest 'the country is asked for only when a rule needs it' => sub {
	my $country = spy 'Test::Lingua::country';
	my $lingua = lingua('gb');

	denied_at(CGI::ACL->new(), $config{client}, lingua => $lingua);
	denied_at(CGI::ACL->new()->allow_country('us'), $config{client}, lingua => $lingua);
	denied_at(CGI::ACL->new()->allow_ip($config{client}), $config{client}, lingua => $lingua);
	is(scalar(() = $country->()), 0, 'not for open, permit-only or listed-address requests');

	denied_at(CGI::ACL->new()->deny_country('ru'), $config{client}, lingua => $lingua);
	my @calls = $country->();
	is(scalar @calls, 1, 'once for a country rule');
	is(refaddr($calls[0][1]), refaddr($lingua), 'on the object which was passed');
	unmock('Test::Lingua', 'country');
};

# ============================================================================
# Configuration from outside the program
# ============================================================================

subtest 'Object::Configure is given the class and the arguments' => sub {
	my $configure = spy 'Object::Configure::configure';
	CGI::ACL->new(dns_timeout => 1);

	my @calls = $configure->();
	is(scalar @calls, 1, 'called once');
	is($calls[0][1], 'CGI::ACL', 'for this class');
	is($calls[0][2]{'dns_timeout'}, 1, 'with the arguments');
	unmock('Object::Configure', 'configure');
};

subtest 'environment variables configure a whole policy' => sub {
	{
		local $ENV{'CGI__ACL__allowed_ips'} = $config{client};
		my $acl = CGI::ACL->new();
		is(denied_at($acl, $config{client}), 0, 'one address: admitted');
		is(denied_at($acl, $config{client_2}), 1, 'one address: others denied');
	}
	{
		local $ENV{'CGI__ACL__allowed_ips'} = "$config{client}, $config{cidr}";
		my $acl = CGI::ACL->new();
		is(denied_at($acl, $config{client}), 0, 'list: address admitted');
		is(denied_at($acl, $config{cidr_inside}), 0, 'list: block admitted');
		is(denied_at($acl, $config{client_2}), 1, 'list: others denied');
	}
	{
		local $ENV{'CGI__ACL__deny_countries'} = '*';
		local $ENV{'CGI__ACL__allow_countries'} = 'GB,us';
		my $acl = CGI::ACL->new();
		is(denied_at($acl, $config{client}, lingua => lingua($_)), 0, "$_ permitted") for ('gb', 'us');
		is(denied_at($acl, $config{client}, lingua => lingua('fr')), 1, 'fr denied');
	}
	{
		local $ENV{'CGI__ACL__allowed_ips'} = 'not-an-address';
		my $acl;
		my @warnings = warnings_from(sub { $acl = CGI::ACL->new() });
		like($warnings[0], qr/is not a valid IP address or CIDR block/, 'a bad value is reported');
		is(denied_at($acl, $config{client}), 1, 'and fails closed');
	}
	{
		# Private state cannot be planted from outside
		local $ENV{'CGI__ACL___cloud_cache'} = 'rubbish';
		my $acl = CGI::ACL->new()->deny_cloud();
		lives_and { is(denied_at($acl, $config{client_2}), 0) } 'a planted cache is ignored';
	}
};

subtest 'lists and single values given to new() work like the setters' => sub {
	for my $value ($config{client}, [ $config{client} ]) {
		my $acl = CGI::ACL->new(allowed_ips => $value);
		is(denied_at($acl, $config{client}), 0, 'listed');
		is(denied_at($acl, $config{client_2}), 1, 'unlisted');

		my $clone = CGI::ACL->new()->new(allowed_ips => $value);
		is(denied_at($clone, $config{client_2}), 1, 'the same for a clone');
	}
	my $acl = CGI::ACL->new(deny_countries => [ 'CN' ]);
	is(denied_at($acl, $config{client}, lingua => lingua('cn')), 1, 'country list');
	throws_ok { CGI::ACL->new(allowed_ips => sub {}) } qr/\ACGI::ACL: allowed_ips must be/,
		'anything else is refused at once';
};

subtest 'a config file supplies the policy' => sub {
	my $dir = tempdir(CLEANUP => 1);
	my $file = write_file(File::Spec->catfile($dir, 'acl.yml'),
		"---\nCGI__ACL:\n  allowed_ips:\n    $config{client}: 1\n");

	for my $acl (CGI::ACL->new(config_file => $file), CGI::ACL->new(config_file => $file)) {
		is(denied_at($acl, $config{client}), 0, 'listed address');
		is(denied_at($acl, $config{client_2}), 1, 'other address');
	}
	my $string = write_file(File::Spec->catfile($dir, 'string.yml'),
		"---\nCGI__ACL:\n  allowed_ips: $config{client}\n");
	is(denied_at(CGI::ACL->new(config_file => $string), $config{client_2}), 1,
		'a single value in a file');

	throws_ok { CGI::ACL->new(config_file => File::Spec->catfile($dir, 'absent.yml')) }
		qr/absent\.yml/, 'a missing file is fatal and named';
};

subtest 'a damaged config file does not open the site' => sub {
	my $dir = tempdir(CLEANUP => 1);

	for my $case (
		[ 'broken YAML', "---\nCGI__ACL:\n  - [unclosed\n   : : {{{\n" ],
		[ 'binary', "\0\1\2garbage" ],
	) {
		my ($label, $content) = @{$case};
		my $file = write_file(File::Spec->catfile($dir, "$label.yml"), $content);
		my $acl = eval { CGI::ACL->new(config_file => $file) };

		TODO: {
			# Object::Configure before 0.29 ignored a file which it could not parse
			local $TODO = (Object::Configure->VERSION() < $config{strict_configure}) ?
				'needs a later Object::Configure' : undef;
			ok(!$acl, "$label: refused");
		}
	}
};

subtest 'an unreadable config file or directory is fatal' => sub {
	plan skip_all => 'Test::Permissions is not installed' unless($have_permissions);

	my $top = tempdir(CLEANUP => 1);
	my $dir = File::Spec->catdir($top, 'conf');
	mkdir($dir) or die "$dir: $!";
	my $file = write_file(File::Spec->catfile($dir, 'acl.yml'),
		"---\nCGI__ACL:\n  deny_cloud: 1\n");
	diag(Test::Permissions::permissions_report($dir)) if($ENV{'TEST_VERBOSE'});

	for my $case ([ 'read', $file ], [ 'search', $dir ]) {
		my ($permission, $target) = @{$case};
		SKIP: {
			my $can = Test::Permissions->can("can_revoke_$permission");
			skip(Test::Permissions::why_not($permission, $dir), 2) unless($can->($dir));

			Test::Permissions::with_revoked($permission => $target, sub {
				throws_ok { CGI::ACL->new(config_file => $file) } qr/acl\.yml/,
					"no $permission permission: fatal, naming the file";
				is(denied_at(CGI::ACL->new()->allow_ip($config{client}), $config{client}), 0,
					'other objects carry on working');
			});
		}
	}
};

# ============================================================================
# Cloud blocking, over real DNS traffic
# ============================================================================

subtest 'cloud clients are turned away and others admitted' => sub {
	needs_dns();
	my $send = spy 'Net::DNS::Resolver::Base::send';
	my $acl = CGI::ACL->new()->deny_cloud()->allow_ip($config{aws})->allow_ip($config{ordinary});

	is(denied_at($acl, $config{aws}), 1, 'cloud host, although listed');
	my @asked = map { $_->[3] } $send->();
	is_deeply(\@asked, [ 'PTR', 'A' ], 'a reverse lookup, then confirmation');
	is(($send->())[0][2], $config{aws}, 'about the client');

	is(denied_at($acl, $config{ordinary}), 0, 'ordinary listed host');
	is(denied_at($acl, $config{client_2}), 1, 'unlisted host with no name');
	is(denied_at(CGI::ACL->new()->deny_cloud(), $config{spoofed}), 0, 'an unconfirmed name is not believed');
	is(denied_at(CGI::ACL->new()->deny_cloud(), $config{aws_v6}), 1, 'IPv6 cloud host');

	my $before = () = $send->();
	is(denied_at($acl, $config{aws}), 1, 'asked again');
	is(scalar(() = $send->()), $before, 'answered from the cache');

	is(denied_at($acl->new(), $config{aws}), 1, 'a clone agrees');
	cmp_ok(scalar(() = $send->()), '>', $before, 'after looking for itself');
	unmock('Net::DNS::Resolver::Base', 'send');
};

subtest 'every kind of rule together' => sub {
	needs_dns();
	my $acl = CGI::ACL->new()
		->deny_cloud()
		->allow_ip($config{client})
		->deny_all_countries()
		->allow_country('gb');

	is(denied_at($acl, $config{aws}, lingua => lingua('gb')), 1, 'cloud beats country');
	is(denied_at($acl, $config{client}), 0, 'listed address needs no country');
	is(denied_at($acl, $config{ordinary}, lingua => lingua('gb')), 0, 'permitted country');
	is(denied_at($acl, $config{ordinary}, lingua => lingua('fr')), 1, 'other country');
};

# A name server in trouble must neither hang nor crash the request, and must
# not weaken the other rules.  Each case runs against a fresh server, so that
# one which is still sleeping cannot delay the next
subtest 'name server failures are survived quickly and quietly' => sub {
	needs_dns();

	for my $fault (qw(silent garbage servfail slow slow_forward)) {
		kill 'KILL', $server_pid;
		waitpid $server_pid, 0;
		start_server() or die 'cannot restart the name server';

		my $open = CGI::ACL->new(dns_timeout => $config{timeout})->deny_cloud();
		my $closed = CGI::ACL->new(dns_timeout => $config{timeout})->deny_cloud()->allow_ip($config{client});

		my $result;
		my $start = time();
		my @warnings = warnings_from(sub {
			lives_ok { $result = denied_at($open, $config{$fault}) } "$fault: lives";
		});
		my $taken = time() - $start;

		is($result, 0, "$fault: treated as an ordinary host");
		cmp_ok($taken, '<', $config{timeout} + $config{slack}, "$fault: gave up in time");
		is_deeply(\@warnings, [], "$fault: no warnings");
		is(denied_at($closed, $config{$fault}), 1, "$fault: the address list still applies");
	}
};

subtest 'an outage is not remembered' => sub {
	needs_dns();
	my $acl = CGI::ACL->new(dns_timeout => $config{timeout})->deny_cloud();

	is(denied_at($acl, $config{flaky}), 0, 'reverse lookup lost');
	is(denied_at($acl, $config{flaky}), 0, 'then the forward lookup');
	is(denied_at($acl, $config{flaky}), 1, 'found once the server recovers');
	is(denied_at($acl, $config{aws}), 1, 'other clients were never affected');
};

subtest 'a broken country lookup denies without crashing' => sub {
	my $acl = CGI::ACL->new()->deny_country('cn');

	for my $failure ("timed out\n", "malformed JSON string at offset 0\n") {
		local $@ = '';
		my $result;
		my @warnings = warnings_from(sub {
			lives_ok { $result = denied_at($acl, $config{client},
				lingua => Test::BrokenLingua->new($failure)) } 'lives';
		});
		is($result, 1, 'denied');
		ok(!$@, 'no error left behind');
		is_deeply(\@warnings, [], 'no warnings');
	}
	is(denied_at($acl, $config{client}, lingua => lingua('gb')), 0, 'the next request is fine');
};

# ============================================================================
# A first-time user
# ============================================================================

subtest 'minimal and unusual orders of calls' => sub {
	local $ENV{'REMOTE_ADDR'};
	delete $ENV{'REMOTE_ADDR'};

	my @warnings = warnings_from(sub {
		is(CGI::ACL->new()->all_denied(), 0, 'no setup at all: open');
		is(CGI::ACL->new()->all_denied(lingua => lingua('gb')), 0, 'an unneeded lingua');
		is(CGI::ACL->new()->allow_country('gb')->all_denied(), 0, 'only a permit list');
		is(CGI::ACL->new()->deny_cloud()->all_denied(), 0, 'command line, cloud rule');
		is(CGI::ACL->new()->allow_ip($config{client})->all_denied(), 1, 'command line, address rule');

		my $acl = CGI::ACL->new();
		$acl->allow_country('gb')->allow_country('gb')->deny_all_countries()->deny_all_countries();
		$acl->allow_ip($config{client})->allow_ip($config{client});
		is($acl->all_denied(lingua => lingua('GB')), 0, 'repeated calls in any order');
		is($acl->all_denied(lingua => lingua('GB')), 0, 'asked twice');
	});
	is_deeply(\@warnings, [], 'none of which warns');
};

subtest 'unnormalised input is refused loudly, never half accepted' => sub {
	for my $raw (" $config{client}", "$config{client} ", "$config{client}\n", 'localhost', "$config{cidr}\n") {
		my $acl = CGI::ACL->new();
		my @warnings = warnings_from(sub { $acl->allow_ip($raw) });
		like($warnings[0], qr/is not a valid IP address or CIDR block/, 'refused');
		is(denied_at($acl, $config{client}), 1, 'and nobody is admitted by it');
	}
	dies_ok { CGI::ACL->all_denied() } 'all_denied() without an object dies';
};

# ============================================================================
# The optional CGI::Lingua
# ============================================================================

subtest 'the same workflow with and without CGI::Lingua installed' => sub {
	my $dir = tempdir(CLEANUP => 1);
	my $script = write_file(File::Spec->catfile($dir, 'workflow.pl'), <<"SCRIPT");
use strict;
use warnings;
use CGI::ACL;
\$ENV{'REMOTE_ADDR'} = '$config{client}';
{ package L; sub country { 'gb' } }
print 'lingua=', (eval { require CGI::Lingua; 1 } ? 1 : 0), ' ',
	CGI::ACL->new()->allow_ip('$config{client}')->all_denied(),
	CGI::ACL->new()->allow_ip('$config{client_2}')->all_denied(),
	CGI::ACL->new()->deny_country('gb')->all_denied(lingua => bless({}, 'L')), "\\n";
SCRIPT

	for my $hidden (0, 1) {
		local $ENV{'PERL5LIB'} = join($^O eq 'MSWin32' ? ';' : ':', grep { !ref } @INC);
		my @options = $hidden ? ('-MTest::Without::Module=CGI::Lingua') : ();
		my $output = capturex($^X, @options, $script);	# dies if the script fails

		my $found = (!$hidden && $have_lingua) ? 1 : 0;
		like($output, qr/\Alingua=$found 011\b/, $hidden ? 'hidden' : 'as installed');
	}
};

subtest 'CGI::Lingua end to end with real GeoIP data' => sub {
	plan skip_all => 'CGI::Lingua is not installed' unless($have_lingua);
	plan skip_all => 'NO_NETWORK_TESTING is set' if($ENV{'NO_NETWORK_TESTING'});

	local $ENV{'REMOTE_ADDR'} = $config{ip_us};
	my $lingua = CGI::Lingua->new(supported => [ 'en' ]);
	my $country = do { local $SIG{__WARN__} = sub {}; $lingua->country() };
	plan skip_all => 'The country cannot be looked up' unless($country);

	is(CGI::ACL->new()->deny_all_countries()->allow_country($country)->all_denied(lingua => $lingua),
		0, "$country permitted");
	is(CGI::ACL->new()->deny_country(uc $country)->all_denied(lingua => $lingua),
		1, "$country denied");
};

done_testing();
