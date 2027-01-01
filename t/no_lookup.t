use strict;
use warnings;

# Something which isn't an address must not be looked up as a host name

use Socket ();

# Imitate a resolver which gives every name an address.  This must be in place
# before CGI::ACL is compiled
BEGIN {
	no warnings 'redefine';
	my $aton = \&Socket::inet_aton;
	*Socket::inet_aton = sub ($) { $aton->($_[0]) // $aton->('192.0.2.99') };
}

use Test::Most;
use Test::Mockingbird;

use CGI::ACL;

my @asked;
my $guard = mock_scoped 'CGI::ACL::_reverse_lookup' => sub { push @asked, $_[0]; return };

for my $address ('not-an-address', '999.999.999.999', '1.2.3.4; rm -rf /') {
	is(CGI::ACL::_verified_rdns($address), undef, "'$address' is refused");
}
is_deeply(\@asked, [], 'and none of them was looked up');

done_testing();
