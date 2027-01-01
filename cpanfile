# Generated from Makefile.PL using makefilepl2cpanfile

requires 'perl', '5.014';

requires 'Carp';
requires 'Net::CIDR';
requires 'Net::DNS';
requires 'Object::Configure';
requires 'Params::Get';
requires 'Readonly';
requires 'Regexp::Common';
requires 'Scalar::Util';
requires 'Socket', '2.000';
requires 'Sub::Protected';
requires 'namespace::clean';

on 'test' => sub {
	requires 'CGI::Lingua', '0.15' if $] >= 5.026;   # needs Perl 5.26; the tests which use it skip without it
	requires 'English';
	requires 'IPC::System::Simple';
	requires 'Readonly';
	requires 'Test::Carp';
	requires 'Test::CleanNamespaces';
	requires 'Test::DescribeMe';
	requires 'Test::Distribution';
	requires 'Test::Memory::Cycle';
	requires 'Test::Mockingbird', '0.12';
	requires 'Test::Most';
	requires 'Test::Needs';
	requires 'Test::NoWarnings';
	requires 'Test::Permissions' if $] >= 5.026;   # needs Perl 5.26; the tests which use it skip without it
	requires 'Test::Returns', '0.03';
	requires 'Test::Warn';
	requires 'Test::Without::Module';
	requires 'WWW::RT::CPAN';
};

on 'develop' => sub {
	requires 'Devel::Cover';
	requires 'Perl::Critic';
	requires 'Test::Pod';
	requires 'Test::Pod::Coverage';
	requires 'WWW::RT::CPAN';
};
