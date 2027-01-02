use strict;
use warnings;
use ExtUtils::MakeMaker 6.64;	# 6.64 for TEST_REQUIRES
use File::Spec;

my $dist = {
	COMPRESS => 'gzip -9f',
	SUFFIX => 'gz'
};

if($^O eq 'darwin') {
	$dist->{'TAR'} = 'gtar';
}

WriteMakefile(
	NAME		=> 'CGI::ACL',
	AUTHOR		=> q{Nigel Horne <njh@nigelhorne.com>},
	VERSION_FROM	=> 'lib/CGI/ACL.pm',
	ABSTRACT_FROM	=> 'lib/CGI/ACL.pm',
	((defined($ExtUtils::MakeMaker::VERSION) &&
	 ($ExtUtils::MakeMaker::VERSION >= 6.3002))
	  ? ('LICENSE'=> 'gpl_2')
	  : ()),
	PL_FILES	=> {},
	CONFIGURE_REQUIRES => {
		'ExtUtils::MakeMaker' => '6.64',
	},
	PREREQ_PM => {
		'Carp' => 0,
		'namespace::clean' => 0,
		'Net::CIDR' => '0.27',	# older versions cannot mix IPv4 and IPv6 blocks
		'Net::DNS' => 0,
		'Object::Configure' => 0,
		'Params::Get' => 0,
		'Readonly' => 0,
		'Regexp::Common' => 0,
		'Scalar::Util' => 0,
		'Socket' => '2.000',
		'Sub::Protected' => 0,
	}, TEST_REQUIRES => {
		($] >= 5.026 ? ('CGI::Lingua' => '0.15') : ()),	# needs Perl 5.26; the tests which use it skip without it
		'Config' => 0,
		'English' => 0,
		'Errno' => 0,
		'File::Find' => 0,
		'File::Path' => 0,
		'File::Spec' => 0,
		'File::Temp' => 0,
		'FindBin' => 0,
		'IO::Socket::INET' => 0,
		'IPC::System::Simple' => 0,
		'POSIX' => 0,
		'Readonly' => 0,
		'Test::Carp' => 0,
		'Test::CleanNamespaces' => 0,
		'Test::DescribeMe' => 0,
		'Test::Distribution' => 0,
		'Test::Memory::Cycle' => 0,
		'Test::Mockingbird' => 0.12,
		'Test::Most' => 0,
		'Test::Needs' => 0,
		'Test::NoWarnings' => 0,
		($] >= 5.026 ? ('Test::Permissions' => '0') : ()),	# needs Perl 5.26; the tests which use it skip without it
		'Test::Returns' => 0.03,
		'Test::Warn' => 0,
		'Test::Without::Module' => 0,
		'Time::HiRes' => 0,
	}, dist => $dist,
	clean		=> { FILES => 'CGI-ACL-*' },
	META_MERGE		=> {
		'meta-spec' => { version => 2 },
		resources => {
			repository => {
				type => 'git',
				url => 'https://github.com/nigelhorne/CGI-ACL.git',
				web => 'https://github.com/nigelhorne/CGI-ACL',
				repository => 'https://github.com/nigelhorne/CGI-ACL',
			}, bugtracker => {
				web => 'https://github.com/nigelhorne/CGI-ACL/issues',
				url => 'https://github.com/nigelhorne/CGI-ACL/issues'
			}
		},
	},
	MIN_PERL_VERSION	=> '5.016'	# Object::Configure requires Perl 5.16
);
