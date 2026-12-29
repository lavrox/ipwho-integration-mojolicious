use strict;
use warnings;

use ExtUtils::MakeMaker;

WriteMakefile(
  NAME             => 'Mojolicious::Plugin::IPWho',
  VERSION_FROM     => 'lib/Mojolicious/Plugin/IPWho.pm',
  ABSTRACT         => 'IP geolocation for Mojolicious with the IPWho.org API (https://www.ipwho.org)',
  AUTHOR           => 'Lavrox',
  LICENSE          => 'mit',
  MIN_PERL_VERSION => '5.026',
  PREREQ_PM        => {
    'Mojolicious'     => '9.56',
    'IO::Socket::SSL' => '2.009',    # HTTPS

    # So that looking up api.ipwho.org doesn't block the event loop. Windows
    # has no hypnotoad, and this module doesn't build there.
    $^O eq 'MSWin32' ? () : ('Net::DNS::Native' => '0.15')
  },
  TEST_REQUIRES => {'Test::More' => '0.96'},
  META_MERGE    => {
    'meta-spec' => {version => 2},
    keywords    => [qw(lavrox ipwho geoip ip-geolocation mojolicious country-blocking)],
    resources   => {
      homepage   => 'https://www.ipwho.org',
      repository => {
        type => 'git',
        url  => 'https://github.com/lavrox/ipwho-integration-mojolicious.git',
        web  => 'https://github.com/lavrox/ipwho-integration-mojolicious'
      },
      bugtracker => {web => 'https://github.com/lavrox/ipwho-integration-mojolicious/issues'}
    }
  },
  test => {TESTS => 't/*.t'}
);
