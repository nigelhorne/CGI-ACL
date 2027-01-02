#!perl

use strict;
use warnings;

use Carp;	# required: prevents Test::Carp glob aliasing from clearing Carp::carp
use Test::Most;
use Test::Mockingbird;

use CGI::ACL;

{
	package Local::Lingua;
	sub country { return 'GB' }
}
my $lingua = bless {}, 'Local::Lingua';

sub denied {
	my ($acl, $addr, @args) = @_;

	local $ENV{REMOTE_ADDR} = $addr;
	return $acl->all_denied(@args);
}

subtest 'IPv4-mapped clients are checked for the cloud as IPv4' => sub {
	my @asked;
	my $guard = mock_scoped 'CGI::ACL::_verified_rdns' => sub {
		push @asked, $_[0];
		return 'ec2-1-2-3-4.compute-1.amazonaws.com';
	};
	my $acl = CGI::ACL->new()->deny_cloud();

	for my $addr ('::ffff:203.0.113.1', '0:0:0:0:0:ffff:cb00:7102') {
		is(denied($acl, $addr), 1, "$addr is denied");
	}
	is_deeply(\@asked, ['203.0.113.1', '203.0.113.2'], 'looked up as IPv4');

	@asked = ();
	is(denied($acl, '::ffff:10.0.0.1'), 0, 'a mapped private address is allowed');
	is_deeply(\@asked, [], 'and is not looked up');
};

subtest 'an IPv4 entry admits the mapped form' => sub {
	my $acl = CGI::ACL->new()->allow_ip('192.0.2.1');

	is(denied($acl, '::ffff:192.0.2.1'), 0, 'allowed');
	is(denied($acl, '::ffff:192.0.2.2'), 1, 'others are not');
};

subtest 'provider patterns match whole domains only' => sub {
	my $hostname;
	my $guard = mock_scoped 'CGI::ACL::_verified_rdns' => sub { return $hostname };

	for my $case (
		[ 'droplet.digitalocean.com', 1 ],
		[ 'abc.digitaloceanspaces.com', 1 ],
		[ 'mydigitalocean.example.org', 0 ],
		[ 'digitalocean.com.example.org', 0 ],
		[ 'srv1.hetzner.de', 1 ],
		[ 'srv1.hetzner.cloud', 1 ],
		[ 'hetzner-fan.example.net', 0 ],
		[ 'static.1.clients.your-server.de', 1 ],
		[ 'notyour-server.de', 0 ],
	) {
		my $expected;
		($hostname, $expected) = @{$case};
		is(denied(CGI::ACL->new()->deny_cloud(), '203.0.113.9'), $expected, $hostname);
	}
};

subtest 'hashes given to new() are normalised' => sub {
	my %deny = (GB => 1);
	my $acl = CGI::ACL->new(deny_countries => \%deny);

	is(denied($acl, '192.0.2.1', lingua => $lingua), 1, 'upper-case code denies');
	is_deeply(\%deny, { GB => 1 }, "the caller's hash is unchanged");

	$acl = CGI::ACL->new(deny_countries => { '*' => 1 }, allow_countries => { Gb => 1 });
	is(denied($acl, '192.0.2.1', lingua => $lingua), 0, 'upper-case code allows');

	$acl = CGI::ACL->new(deny_countries => { GB => 0 });
	is(denied($acl, '192.0.2.1', lingua => $lingua), 0, 'a false value stays false');

	warning_like { $acl = CGI::ACL->new(allowed_ips => { rubbish => 1 }) }
		qr/'rubbish' is not a valid IP address/, 'a bad address is reported';
	is_deeply($acl->{allowed_ips}, {}, 'and not stored');
	is(denied($acl, '192.0.2.1'), 1, 'leaving the list closed');
};

subtest 'unknown arguments are reported' => sub {
	my @expected = (qr/unknown argument\(s\): deny_clouds, zzz/);

	warning_like { CGI::ACL->new(deny_clouds => 1, zzz => 1) } $expected[0], 'by new()';

	my $acl = CGI::ACL->new();
	warning_like { $acl->new(deny_clouds => 1, zzz => 1) } $expected[0], 'by a clone';

	my @warnings;
	local $SIG{__WARN__} = sub { push @warnings, @_ };
	CGI::ACL->new(deny_cloud => 1, dns_timeout => 1, _cloud_cache => {});
	is_deeply(\@warnings, [], 'known and private arguments are not reported');
};

done_testing();
