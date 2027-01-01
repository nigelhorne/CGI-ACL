use strict;
use warnings;

# Every address of a host must be checked, not just the first

use Socket qw(AF_INET inet_aton);

# Must be in place before CGI::ACL is compiled
BEGIN {
	*CORE::GLOBAL::gethostbyname = sub ($) {
		return ($_[0], '', AF_INET, 4, map { inet_aton($_) } '192.0.2.1', '192.0.2.2');
	};
}

use Test::Most tests => 1;

use CGI::ACL;

# A name without a dot is left to the system
is_deeply([ CGI::ACL::_rdns_forward('multihomed', AF_INET) ], [ '192.0.2.1', '192.0.2.2' ],
	'all the addresses are returned');
