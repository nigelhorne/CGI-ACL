#!perl

use strict;
use warnings;

use Test::Most;
use Test::Needs 'Test::CleanNamespaces';

use CGI::ACL;

# Nothing which the module imports may be callable as one of its methods
for my $import (qw(AF_INET Readonly SOCK_STREAM blessed carp confess croak inet_aton inet_ntoa mx rr)) {
	ok(!CGI::ACL->can($import), "$import is not a method of CGI::ACL");
}

done_testing();
