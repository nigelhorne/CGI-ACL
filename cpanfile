# Generated from Makefile.PL using makefilepl2cpanfile

requires 'perl', '5.016';

requires 'Carp';
requires 'Net::CIDR', '0.27';   # older versions cannot mix IPv4 and IPv6 blocks
requires 'Net::DNS';
requires 'Object::Configure';
requires 'Params::Get';
requires 'Readonly';
requires 'Regexp::Common';
requires 'Scalar::Util';
requires 'Socket', '2.000';
requires 'Sub::Protected';
requires 'namespace::clean';

on 'configure' => sub {
	requires 'ExtUtils::MakeMaker', '6.64';
};

on 'test' => sub {
	requires 'CGI::Lingua', '0.15' if $] >= 5.026;   # needs Perl 5.26; the tests which use it skip without it
	requires 'Config';
	requires 'English';
	requires 'Errno';
	requires 'File::Find';
	requires 'File::Path';
	requires 'File::Spec';
	requires 'File::Temp';
	requires 'FindBin';
	requires 'IO::Socket::INET';
	requires 'IPC::System::Simple';
	requires 'POSIX';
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
	requires 'Time::HiRes';
};

on 'develop' => sub {
	requires 'Devel::Cover';
	requires 'Perl::Critic';
	requires 'Test::Pod';
	requires 'Test::Pod::Coverage';
	requires 'WWW::RT::CPAN';
};
