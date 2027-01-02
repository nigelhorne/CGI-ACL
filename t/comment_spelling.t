#!perl

use 5.006;
use strict;
use warnings;
use Test::Most;

if($ENV{AUTHOR_TESTING} ) {
	eval 'use Test::Spelling::Comment 0.002';
	if($@) {
		plan(skip_all => 'Test::Spelling::Comment required for testing comment spelling');
	} else {
		Test::Spelling::Comment->new()->add_stopwords(<DATA>)->all_files_ok();
	}
} else {
	plan(skip_all => 'Author tests not required for installation');
}

__DATA__
GPL
TODO
ACL
addr
Akamai
CIDR
cfg
cidradd
cidrlist
Detaint
DigitalOcean
dns
env
getaddrinfo
getnameinfo
Hetzner
ip
ips
KiB
lingua
Linode
loopback
memoise
memoised
OVH
params
TTL
AAAA
aton
arpa
FQDNs
iff
INET
inet
lowercased
mistyped
ntoa
pton
rDNS
rdns
SIGALRM
