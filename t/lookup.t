use Mojo::Base -strict;

# The visitor's address goes in X-Forwarded-For, as one proxy would write it.
BEGIN { $ENV{MOJO_REVERSE_PROXY} = 1 }

use Mojo::File qw(curfile);
use lib curfile->sibling('lib')->to_string;

use Mojo::IOLoop;
use Mojo::IOLoop::Client;
use Mojo::Promise;
use Mojo::Server::PSGI;
use Mojo::UserAgent;
use Test::Mojo;
use Test::More;
use Time::HiRes qw(sleep time);
use TestIPWho;

# Asks as a visitor from `ip` and returns what $c->ipwho held.
sub seen {
  my ($t, $ip, $path) = @_;
  return $t->get_ok($path // '/' => defined $ip ? {'X-Forwarded-For' => $ip} : {})->status_is(200)->tx->res->json;
}

sub answer {
  my ($status, $body) = @_;
  return sub { $_[0]->render(data => $body, status => $status, format => 'json') };
}

subtest 'sets country, currency, time zone and VPN/Tor flags' => sub {
  my $api  = fake_api();
  my $body = seen(Test::Mojo->new(app_with($api)), '91.0.0.1');
  is $body->{ip},           '91.0.0.1';
  is $body->{country_code}, 'DE';
  is $body->{country},      'Germany';
  ok $body->{is_eu};
  is $body->{currency}, 'EUR';
  is $body->{timezone}, 'Europe/Berlin';
  ok defined $body->{is_vpn} && !$body->{is_vpn};
  ok defined $body->{is_tor} && !$body->{is_tor};
  is $body->{error},                          undef;
  is $body->{data}{geoLocation}{postal_Code}, '40211';                    # the API's own key names
  is $body->{data}{geoLocation}{city},        "D\x{fc}sseldorf";
  ok !exists $body->{data}{timezone}{current_time};
};

subtest 'flags stay true and false in JSON' => sub {
  Test::Mojo->new(app_with(fake_api()))->get_ok('/' => {'X-Forwarded-For' => '91.0.0.1'})
    ->content_like(qr/"is_eu":true/)->content_like(qr/"is_vpn":false/)->content_like(qr/"isTor":false/);
};

subtest 'an action that dies after the lookup is an ordinary error' => sub {
  my $app = app_with(fake_api());
  $app->routes->get('/broken' => sub { die "broken action\n" });
  Test::Mojo->new($app)->get_ok('/broken' => {'X-Forwarded-For' => '91.0.0.1'})->status_is(500);
};

subtest 'an address with no known country gives undef, not "in the EU"' => sub {

  # The shape returned for 2606:4700:4700::1111 on 29 December 2026.
  my $shape = '{"success":true,"data":{"currency":null,"geoLocation":{"countryCode":null,"country":null,"is_in_eu":true}}}';
  my $body  = seen(Test::Mojo->new(app_with(fake_api(reply => answer(200, $shape)))), '2606:4700:4700::1111');
  is $body->{$_}, undef, $_ for qw(country_code country is_eu currency timezone is_vpn is_tor error);
};

subtest 'sends the key in a header only, and does not follow redirects' => sub {
  local $ENV{MOJO_MAX_REDIRECTS} = 5;
  local $ENV{MOJO_INSECURE}      = 1;
  my $api = fake_api(
    reply => sub {
      my ($c, $n) = @_;
      $c->res->headers->location('/stolen');
      $c->rendered(302);
    }
  );
  my $body = seen(Test::Mojo->new(app_with($api)), '91.0.0.1');
  is $body->{error},       'http_302';
  is scalar @{$api->{calls}}, 1;
  is $api->{urls}[0], 'https://api.ipwho.org/ip/91.0.0.1?get=geoLocation,timezone,currency,security';
  is $api->{calls}[0]{key},  'test-key';
  is $api->{calls}[0]{path}, '/ip/91.0.0.1';
  is $api->{calls}[0]{get},  'geoLocation,timezone,currency,security';
  is $api->{calls}[0]{ua},   "ipwho-mojolicious/$Mojolicious::Plugin::IPWho::VERSION";
  is $api->{ua}->max_redirects,   0;
  is $api->{ua}->request_timeout, 1.5;
  ok !$api->{ua}->insecure;
};

subtest 'the key can come from IPWHO_API_KEY' => sub {
  local $ENV{IPWHO_API_KEY} = ' from-env ';
  my $api = fake_api();
  my $app = app_with($api, api_key => undef);
  seen(Test::Mojo->new($app), '91.0.0.1');
  is $api->{calls}[0]{key}, 'from-env';
};

subtest 'one lookup for repeat and simultaneous requests from one address' => sub {
  my $api = fake_api(
    reply => sub {
      my $c = shift->render_later;
      Mojo::IOLoop->timer(0.2 => sub { $c->render(data => germany, format => 'json') });
    }
  );
  my $t = Test::Mojo->new(app_with($api));
  my @codes;
  Mojo::Promise->all(map { $t->ua->get_p('/' => {'X-Forwarded-For' => '91.0.0.1'}) } 1 .. 3)->then(
    sub {
      @codes = map { $_->[0]->res->json->{country_code} } @_;
    }
  )->wait;
  is_deeply \@codes, ['DE', 'DE', 'DE'];
  seen($t, '91.0.0.1');
  is scalar @{$api->{calls}}, 1;
};

subtest 'a slow lookup does not block other requests' => sub {
  my $api = fake_api(
    reply => sub {
      my $c = shift->render_later;
      Mojo::IOLoop->timer(0.5 => sub { $c->render(data => germany, format => 'json') });
    }
  );
  my $app = app_with($api, skip => sub { defined $_[0]->req->headers->header('X-Skip') });
  my $t   = Test::Mojo->new($app);
  my @done;
  Mojo::Promise->all(
    $t->ua->get_p('/' => {'X-Forwarded-For' => '91.0.0.1'})->then(sub { push @done, 'looked up' }),
    Mojo::Promise->timer(0.1)->then(sub { $t->ua->get_p('/' => {'X-Skip' => 1}) })
      ->then(sub { push @done, 'skipped' })
  )->wait;
  is_deeply \@done, ['skipped', 'looked up'];
};

subtest 'looks an address up again when the cache time is over' => sub {
  my $api = fake_api();
  my $t   = Test::Mojo->new(app_with($api, cache_ttl => 0.01));
  seen($t, '91.0.0.1');
  sleep 0.05;
  seen($t, '91.0.0.1');
  is scalar @{$api->{calls}}, 2;
};

subtest 'keeps at most max_entries addresses, dropping the oldest' => sub {
  my $api = fake_api();
  my $t   = Test::Mojo->new(app_with($api, max_entries => 2));
  seen($t, $_) for '91.0.0.1', '91.0.0.2', '91.0.0.3', '91.0.0.3', '91.0.0.2';
  is scalar @{$api->{calls}}, 3;
  seen($t, '91.0.0.1');
  is scalar @{$api->{calls}}, 4;
};

subtest 'private, reserved and unreadable addresses are not sent' => sub {
  my $api = fake_api();
  my $t   = Test::Mojo->new(app_with($api));
  for my $ip (
    '10.0.0.1', '192.168.1.5', '172.16.0.1', '100.64.0.1', '127.0.0.1', '192.0.2.1', '198.51.100.7',
    '203.0.113.9', '::1', 'fd00::1', 'fe80::1%eth0', 'ff02::1', '64:ff9b::5b00:1', '2001:db8::1',
    '::ffff:127.0.0.1', '::ffff:a00:1', 'garbage', '91.0.0.256'
    )
  {
    is seen($t, $ip)->{error}, 'no_public_ip', $ip;
  }
  is scalar @{$api->{calls}}, 0;
};

subtest 'IPv4 written as IPv6 is looked up as IPv4, and a /64 shares one lookup' => sub {
  my $api = fake_api();
  my $t   = Test::Mojo->new(app_with($api));
  is seen($t, '91.0.0.1:5555')->{ip},          '91.0.0.1';
  is seen($t, '::ffff:5b00:2')->{ip},          '91.0.0.2';
  is seen($t, '0:0:0:0:0:ffff:5b00:3')->{ip},  '91.0.0.3';
  is seen($t, '[::ffff:91.0.0.4]:443')->{ip},  '91.0.0.4';
  is scalar @{$api->{calls}}, 4;

  is seen($t, '2a02:8100:1:2::1')->{ip}, '2a02:8100:1:2::1';
  my $second = seen($t, '2a02:8100:0001:0002:ffff:ffff:ffff:ffff');
  is $second->{ip},           '2a02:8100:0001:0002:ffff:ffff:ffff:ffff';
  is $second->{country_code}, 'DE';
  is scalar @{$api->{calls}}, 5;
  seen($t, '2a02:8100:1:3::1');
  is scalar @{$api->{calls}}, 6;
};

subtest "Mojolicious' own proxy settings decide the address" => sub {

  # One proxy: the last entry, from all the header lines.
  my $one = Test::Mojo->new(app_with(fake_api()));
  is seen($one, '8.8.4.4, 91.0.0.1')->{ip}, '91.0.0.1';
  is seen($one, ['8.8.4.4', '91.0.0.2'])->{ip}, '91.0.0.2';
  my $body = $one->get_ok('/' => {'X-Forwarded-For' => '91.0.0.3', 'X_Forwarded_For' => '8.8.4.4'})->tx->res->json;
  is $body->{ip}, '91.0.0.3', 'a look-alike header does not replace it';

  {
    local $ENV{MOJO_REVERSE_PROXY} = 0;
    my $api = fake_api();
    is seen(Test::Mojo->new(app_with($api)), '8.8.4.4')->{error}, 'no_public_ip', 'the header is not read';
    is scalar @{$api->{calls}}, 0;
  }
  {
    local $ENV{MOJO_TRUSTED_PROXIES} = '127.0.0.0/8, 10.0.0.0/8';
    is seen(Test::Mojo->new(app_with(fake_api())), '8.8.4.4, 91.0.0.1, 10.0.0.2')->{ip}, '91.0.0.1';
  }
  {
    local $ENV{MOJO_TRUSTED_PROXIES} = '10.0.0.0/8';    # the peer is not one of them
    is seen(Test::Mojo->new(app_with(fake_api())), '8.8.4.4')->{error}, 'no_public_ip';
  }
};

subtest 'skip makes no lookup, and client_ip replaces the address' => sub {
  my $api = fake_api();
  my $app = app_with(
    $api,
    skip      => sub { $_[0]->req->url->path->to_route eq '/health' },
    client_ip => sub {'91.0.0.9'}
  );
  $app->routes->get('/health' => sub { $_[0]->render(json => $_[0]->ipwho) });
  my $t = Test::Mojo->new($app);
  is seen($t, undef, '/health')->{error}, 'skipped';
  is scalar @{$api->{calls}}, 0;
  is seen($t)->{ip}, '91.0.0.9';
};

subtest 'a hook that returns a promise is an error, not a silent skip' => sub {
  for my $name (qw(skip client_ip)) {
    my $api = fake_api();
    my $t   = Test::Mojo->new(app_with($api, $name => sub { Mojo::Promise->resolve(0) }));
    $t->get_ok('/')->status_is(500);
    is scalar @{$api->{calls}}, 0, $name;
  }
};

subtest 'failures never fail the request, and say why' => sub {
  my @cases = (
    ['not_found',           404, '{"success":false,"message":"Reserved range/Invalid IP address"}'],
    ['invalid_api_key',     401, '{"error":"invalid_api_key"}'],
    ['missing_entitlement', 403, '{"error":"missing_entitlement"}'],
    ['rate_limit_exceeded', 429, '{"error":"rate_limit_exceeded"}'],
    ['runtime_unavailable', 503, '{"error":"runtime_unavailable"}'],
    ['http_500',            500, '{"success":false,"message":"lookup error"}'],
    ['http_404',            404, '<html>not found</html>'],
    ['bad_response',        200, '<html>'],
    ['bad_response',        200, '"text"'],
    ['bad_response',        200, '{"success":true,"data":null}'],
    ['bad_response',        200, '{"success":"false","data":{}}'],
  );
  for my $case (@cases) {
    my ($code, $status, $reply) = @$case;
    my @reported;
    my $app  = app_with(fake_api(reply => answer($status, $reply)), on_error => sub { push @reported, $_[0]{code} });
    my $body = seen(Test::Mojo->new($app), '91.0.0.1');
    is $body->{error},        $code, "$status $reply";
    is $body->{country_code}, undef;
    is $body->{data},         undef;

    # "No such address" is an answer, not a failure.
    is_deeply \@reported, $code eq 'not_found' ? [] : [$code];
  }
};

subtest 'a connection that fails, and an API that is too slow' => sub {
  my $api = fake_api();
  $api->{ua}->on(start => sub { $_[1]->req->url->port(1) });
  is seen(Test::Mojo->new(app_with($api)), '91.0.0.1')->{error}, 'network_error';

  my @held;
  my $slow = fake_api(reply => sub { push @held, $_[0]->render_later });
  my $t    = Test::Mojo->new(app_with($slow, timeout => 0.3));
  my $start = time;
  is seen($t, '91.0.0.1')->{error}, 'timeout';
  cmp_ok time - $start, '<', 2;

  # Without Net::DNS::Native a name lookup isn't bounded by the limit, so
  # lookups pause briefly. CI runs this file with and without it.
  is seen($t, '91.0.0.2')->{error}, 'timeout';
  is scalar @{$slow->{calls}}, Mojo::IOLoop::Client->can_nnr ? 2 : 1;
};

subtest 'the time limit covers the whole call, even if the user agent starts its timer again' => sub {
  my $slow = fake_api(
    reply => sub {
      my $c = shift->render_later;
      Mojo::IOLoop->timer(0.8 => sub { $c->render(data => germany, format => 'json') });
    }
  );
  my @reported;
  my $t = Test::Mojo->new(app_with($slow, timeout => 0.3, on_error => sub { push @reported, $_[0]{code} }));

  # As through an HTTPS proxy, where a new request timer starts after CONNECT.
  $slow->{ua}->on(start => sub { $_[0]->request_timeout(30)->inactivity_timeout(30) });
  my $start = time;
  is seen($t, '91.0.0.1')->{error}, 'timeout';
  cmp_ok time - $start, '<', 0.7;
  Mojo::Promise->timer(1)->wait;
  is_deeply \@reported, ['timeout'], 'the late answer is ignored';
};

subtest 'only so many lookups are in flight at once' => sub {
  no warnings 'once';
  local $Mojolicious::Plugin::IPWho::MAX_IN_FLIGHT = 1;
  my $api = fake_api(
    reply => sub {
      my $c = shift->render_later;
      Mojo::IOLoop->timer(0.3 => sub { $c->render(data => germany, format => 'json') });
    }
  );
  my $t = Test::Mojo->new(app_with($api));
  my @errors;
  Mojo::Promise->all(
    $t->ua->get_p('/' => {'X-Forwarded-For' => '91.0.0.1'}),
    Mojo::Promise->timer(0.1)->then(sub { $t->ua->get_p('/' => {'X-Forwarded-For' => '91.0.0.2'}) })
  )->then(sub { @errors = map { $_->[0]->res->json->{error} } @_ })->wait;
  is_deeply \@errors, [undef, 'network_error'];
  is scalar @{$api->{calls}}, 1;
  is seen($t, '91.0.0.2')->{country_code}, 'DE', 'tried again on its next request';
};

subtest 'after a refusal it stops calling for a while' => sub {
  for my $status (401, 403, 429) {
    my $api = fake_api(reply => answer($status, '{"error":"rate_limit_exceeded"}'));
    my $t   = Test::Mojo->new(app_with($api));
    seen($t, '91.0.0.1');
    is seen($t, '91.0.0.2')->{error}, 'rate_limit_exceeded';
    is scalar @{$api->{calls}}, 1, "status $status";
  }
};

subtest 'after a burst limit it calls again about a second later' => sub {
  my $api = fake_api(
    reply => sub {
      my ($c, $n) = @_;
      return $c->render(data => germany, format => 'json') if $n > 1;
      $c->render(data => '{"error":"burst_limit_exceeded"}', status => 429, format => 'json');
    }
  );
  my $t = Test::Mojo->new(app_with($api));
  seen($t, '91.0.0.1');
  sleep 1.2;
  is seen($t, '91.0.0.1')->{country_code}, 'DE';
};

subtest 'a late burst refusal does not cut a longer pause short' => sub {
  my $api = fake_api(
    reply => sub {
      my $c     = shift->render_later;
      my $burst = $c->req->url->path =~ /91\.0\.0\.2/;
      Mojo::IOLoop->timer(
        ($burst ? 0.3 : 0.05) => sub {
          my $code = $burst ? 'burst_limit_exceeded' : 'rate_limit_exceeded';
          $c->render(json => {error => $code}, status => 429);
        }
      );
    }
  );
  my $t = Test::Mojo->new(app_with($api));
  Mojo::Promise->all(map { $t->ua->get_p('/' => {'X-Forwarded-For' => "91.0.0.$_"}) } 1, 2)->wait;
  sleep 1.2;
  is seen($t, '91.0.0.3')->{error}, 'rate_limit_exceeded';
  is scalar @{$api->{calls}}, 2;
};

subtest 'a known country is kept when a later lookup fails or is refused' => sub {
  for my $status (500, 429) {
    my $api = fake_api(
      reply => sub {
        my ($c, $n) = @_;
        return $c->render(data => germany, format => 'json') if $n == 1;
        $c->render(json => {error => 'rate_limit_exceeded'}, status => $status);
      }
    );
    my $t = Test::Mojo->new(app_with($api, cache_ttl => 0.01));
    for my $i (1 .. 3) {
      is seen($t, '91.0.0.1')->{country_code}, 'DE', "$status, request $i";
      sleep 0.05;
    }
  }
};

subtest 'changing what one request holds does not change the cache' => sub {
  my $app = app_with(fake_api());
  $app->routes->get(
    '/change' => sub {
      my $c = shift;
      $c->ipwho->{country_code} = 'XX';
      $c->ipwho->{data}{geoLocation}{countryCode} = 'XX';
      $c->render(text => 'changed');
    }
  );
  my $t = Test::Mojo->new($app);
  $t->get_ok('/change' => {'X-Forwarded-For' => '91.0.0.1'})->status_is(200);
  my $body = seen($t, '91.0.0.1');
  is $body->{country_code}, 'DE';
  is $body->{data}{geoLocation}{countryCode}, 'DE';
};

subtest 'nothing reported or logged holds the key' => sub {
  my @reported;
  my $api = fake_api(reply => answer(500, '{"error":"secret-key-123 is wrong"}'));
  my $app = app_with($api, api_key => 'secret-key-123', on_error => sub { push @reported, $_[0] });
  seen(Test::Mojo->new($app), '91.0.0.1');
  is scalar @reported, 1;
  is_deeply [sort keys %{$reported[0]}], [qw(code message status)];

  my $broken = fake_api();
  $broken->{ua}->on(start => sub { $_[1]->req->url->port(1) });
  my $logged  = app_with($broken, api_key => 'secret-key-123', on_error => undef);
  my @lines;
  $logged->log->level('warn')->unsubscribe('message');
  $logged->log->on(message => sub { shift; shift; push @lines, @_ });
  seen(Test::Mojo->new($logged), '91.0.0.1');
  like "@lines",   qr/lookup failed \(network_error\)/;
  unlike "@lines", qr/secret-key-123/;
};

subtest 'an on_error that fails does not fail the request' => sub {
  my @warnings;
  local $SIG{__WARN__} = sub { push @warnings, @_ };
  for my $hook (sub { die "logger down\n" }, sub { Mojo::Promise->reject('logger down') }) {
    my $t = Test::Mojo->new(app_with(fake_api(reply => answer(500, '{}')), on_error => $hook));
    is seen($t, '91.0.0.1')->{error}, 'http_500';
  }
  Mojo::Promise->timer(0.05)->wait;
  is_deeply \@warnings, [];
};

subtest 'warns once when a forwarded request has no public address' => sub {
  my @reported;
  my $t = Test::Mojo->new(app_with(fake_api(), on_error => sub { push @reported, $_[0]{message} }));
  seen($t);
  is scalar @reported, 0;    # local development: nothing forwarded, nothing to say
  seen($t, '10.0.0.1');
  seen($t, '10.0.0.2');
  is scalar @reported, 1;
  like $reported[0], qr/trusted_proxies/;
};

subtest 'without a running event loop (PSGI, CGI) the worker waits' => sub {
  my $loop = Mojo::UserAgent->new->ioloop;
  my $api  = fake_api(ioloop => $loop);
  $api->{ua}->ioloop($loop);
  my $psgi = Mojo::Server::PSGI->new(app => app_with($api))->to_psgi_app;

  open my $input, '<', \(my $empty = '');
  my $res = $psgi->(
    {
      REQUEST_METHOD       => 'GET',
      PATH_INFO            => '/',
      QUERY_STRING         => '',
      SERVER_PROTOCOL      => 'HTTP/1.1',
      REMOTE_ADDR          => '127.0.0.1',
      HTTP_X_FORWARDED_FOR => '91.0.0.1',
      'psgi.input'         => $input
    }
  );
  my $body = '';
  while (defined(my $chunk = $res->[2]->getline)) { $body .= $chunk }
  is $res->[0], 200;
  like $body, qr/"country_code":"DE"/;
  is scalar @{$api->{calls}}, 1;
};

done_testing;
