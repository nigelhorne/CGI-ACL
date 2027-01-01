use strict;
use warnings;

# A name server which never answers must not keep the client waiting

use IO::Socket::INET;
use Test::Most;
use Test::Mockingbird;
use Time::HiRes qw(time);

use CGI::ACL;

# A port which accepts questions and never replies
my $silent = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Proto => 'udp')
	or plan(skip_all => "Can't open a local socket: $!");

my $real_new = Net::DNS::Resolver->can('new');
my $guard = mock_scoped 'Net::DNS::Resolver::new' => sub {
	my ($class, %args) = @_;
	return $real_new->($class, %args, nameservers => ['127.0.0.1'], port => $silent->sockport());
};

local $ENV{'REMOTE_ADDR'} = '198.51.100.7';

for my $case ([ 'the default', {}, 2 ], [ 'dns_timeout => 1', { dns_timeout => 1 }, 1 ]) {
	my ($name, $args, $seconds) = @{$case};
	my $acl = CGI::ACL->new($args)->deny_cloud();

	my $start = time();
	is($acl->all_denied(), 0, "$name: a client whose name can't be found is allowed");
	my $taken = time() - $start;

	cmp_ok($taken, '>=', $seconds - 0.5, "$name: the name server was waited for");
	cmp_ok($taken, '<', $seconds + 1.5, "$name: and then given up on");
	ok(!$acl->{_cloud_cache}{$ENV{'REMOTE_ADDR'}}, "$name: a timeout is not cached");
}

done_testing();
