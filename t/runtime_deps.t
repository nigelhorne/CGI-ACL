#!perl

# The module must load with none of the modules which only the tests need, or it
# would fail on a machine which installed it without running them

use strict;
use warnings;

use Test::Most;
use Test::Needs 'Test::Without::Module';

# IPC::System::Simple is not here: Object::Configure needs it to load
my @test_only = qw(
	CGI::Lingua
	English
	Test::Carp
	Test::CleanNamespaces
	Test::DescribeMe
	Test::Distribution
	Test::Memory::Cycle
	Test::Mockingbird
	Test::Needs
	Test::NoWarnings
	Test::Permissions
	Test::Returns
	Test::Warn
);

for my $module (@test_only) {
	my @command = ($^X, (map { "-I$_" } grep { !ref } @INC),
		"-MTest::Without::Module=$module", '-e', 'require CGI::ACL');
	is(system(@command), 0, "loads without $module");
}

done_testing();
