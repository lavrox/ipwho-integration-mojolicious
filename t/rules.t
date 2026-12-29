use Mojo::Base -strict;

BEGIN { $ENV{MOJO_REVERSE_PROXY} = 1 }

use Mojo::File qw(curfile tempdir);
use lib curfile->sibling('lib')->to_string;

use Mojo::IOLoop;
use Mojolicious;
use Test::Mojo;
use Test::More;
use TestIPWho;

# Every visitor is in Germany unless the test says otherwise.
my %FROM = ('X-Forwarded-For' => '91.0.0.1');

sub secret { $_[0]->render(text => 'secret content') }

sub australian {
  return fake_api(reply => sub { $_[0]->render(data => australia, format => 'json') });
}

sub broken {
  return fake_api(reply => sub { $_[0]->render(json => {}, status => 500) });
}

# An application with app-wide rules and one route.
sub guarded {
  my ($api, %options) = @_;
  my $app = app_with($api, %options);
  $app->routes->get('/page' => \&secret);
  return Test::Mojo->new($app);
}

subtest 'an app-wide block list' => sub {
  guarded(fake_api(), block => [' de ', ''])->get_ok('/page' => \%FROM)->status_is(403)
    ->header_is('Cache-Control' => 'private, no-store')->content_unlike(qr/secret/);
  guarded(fake_api(), block => ['DE'], status => 451)->get_ok('/page' => \%FROM)->status_is(451);
  guarded(fake_api(), block => ['FR'])->get_ok('/page' => \%FROM)->status_is(200);
  guarded(fake_api(), block => [])->get_ok('/page' => \%FROM)->status_is(200);
};

subtest 'an app-wide allow list' => sub {
  guarded(fake_api(), allow => ['DE', 'FR'])->get_ok('/page' => \%FROM)->status_is(200);
  guarded(fake_api(), allow => ['AU'])->get_ok('/page' => \%FROM)->status_is(403)->content_unlike(qr/secret/);
};

subtest 'app-wide rules cover static files, unknown paths, other methods and mounted apps' => sub {
  my $dir = tempdir;
  $dir->child('file.txt')->spew('secret content');
  for my $case ([fake_api(), 403], [australian(), 200]) {
    my ($api, $status) = @$case;
    my $app = app_with($api, block => ['DE']);
    $app->static->paths([$dir->to_string]);
    my $mounted = Mojolicious->new;
    $mounted->log->level('fatal');
    $mounted->routes->get('/' => \&secret);
    $app->routes->any('/sub')->partial(1)->to(app => $mounted);
    my $t = Test::Mojo->new($app);
    $t->get_ok('/file.txt' => \%FROM)->status_is($status);
    $t->head_ok('/file.txt' => \%FROM)->status_is($status);
    $t->get_ok('/sub' => \%FROM)->status_is($status);
    $t->post_ok('/' => \%FROM)->status_is($status);
    $t->get_ok('/nothing' => \%FROM)->status_is($status == 403 ? 403 : 404);
  }
};

subtest 'a mounted application with the plugin and its own rules' => sub {
  for my $outer_too (1, 0) {
    my $api     = fake_api();
    my $mounted = app_with($api, block => ['DE']);
    $mounted->routes->get('/page' => \&secret);
    my $app = $outer_too ? app_with($api) : Mojolicious->new;
    $app->log->level('fatal');
    $app->routes->any('/sub')->partial(1)->to(app => $mounted);
    my $t = Test::Mojo->new($app);
    $t->get_ok('/sub/page' => \%FROM)->status_is(403)->content_unlike(qr/secret content/);
    is scalar @{$api->{calls}}, 1, $outer_too ? 'one lookup between them' : 'looked up by the mounted one';
  }
};

subtest 'a mounted rule looks up for itself when the outer application got no answer' => sub {
  my %outer = (
    'skipped'    => [fake_api(), skip => sub {1}],
    'failed'     => [broken()],
    'no address' => [fake_api(), client_ip => sub {undef}]
  );
  for my $why (sort keys %outer) {
    my ($outer_api, %options) = @{$outer{$why}};
    my $mounted = app_with(fake_api(), block => ['DE']);
    $mounted->routes->get('/page' => \&secret);
    my $app = app_with($outer_api, %options);
    $app->routes->any('/sub')->partial(1)->to(app => $mounted);
    my $t = Test::Mojo->new($app);

    # A new visitor to the mounted application, then one it has cached.
    $t->get_ok('/sub/page' => \%FROM)->status_is(403, "$why, visit $_")->content_unlike(qr/secret content/) for 1, 2;
  }
};

subtest 'an unknown country is let through, unless unknown is "block"' => sub {
  guarded(broken(), block => ['DE'])->get_ok('/page' => \%FROM)->status_is(200);
  guarded(broken(), allow => ['AU'])->get_ok('/page' => \%FROM)->status_is(200);
  guarded(broken(), block => ['DE'], unknown => 'block')->get_ok('/page' => \%FROM)->status_is(403);
};

# Route rules: a group under /members and a single route, /shop.
sub routed {
  my $api = shift;
  my $app = app_with($api);
  my $r   = $app->routes;
  my $members = $r->under('/members')->ipwho_allow(['AU']);
  $members->get('/' => \&secret);
  $members->get('/list' => \&secret);
  $members->websocket(
    '/ws' => sub {
      my $c = shift;
      $c->on(message => sub { $_[0]->send('secret content') });
    }
  );
  $r->ipwho_block(['DE'])->get('/shop' => \&secret);
  return Test::Mojo->new($app);
}

my @SERVED = ('/members', '/members/', '/members/list', '/members%2Flist', '/shop', '/shop/', '/%73hop', '/%6Dembers');

subtest 'route rules hold for every spelling the router takes to the same route' => sub {
  my $germany = routed(fake_api());
  for my $path (@SERVED) {
    $germany->get_ok($path => \%FROM)->status_is(403, $path)->content_unlike(qr/secret/);
  }
  for my $path ('//members', '/members//list', '/MEMBERS', '/SHOP', '/x/../shop', '/./shop', '/shop.json') {
    $germany->get_ok($path => \%FROM)->content_unlike(qr/secret content/, $path);
  }
  $germany->get_ok('/' => \%FROM)->status_is(200);    # outside the rules

  my $australia = routed(australian());
  $australia->get_ok($_ => \%FROM)->status_is(200, $_)->content_is('secret content') for @SERVED;
};

# Whether a websocket request was upgraded, and the status it got.
sub handshake {
  my ($t, $path) = @_;
  my $result;
  $t->ua->websocket(
    $path => \%FROM => sub {
      my (undef, $tx) = @_;
      $result = [$tx->is_websocket ? 1 : 0, $tx->res->code];
      $tx->finish if $tx->is_websocket;
      Mojo::IOLoop->stop;
    }
  );
  Mojo::IOLoop->start;
  return $result;
}

subtest 'a websocket under a rule is refused at the handshake' => sub {
  is_deeply handshake(routed(fake_api()), '/members/ws'), [0, 403], 'refused, and not upgraded';
  routed(australian())->websocket_ok('/members/ws' => \%FROM)->send_ok('hi')->message_ok->message_is('secret content')
    ->finish_ok;

  # App-wide, the same.
  my $app = app_with(fake_api(), block => ['DE']);
  $app->routes->websocket('/ws' => sub { $_[0]->on(message => sub { $_[0]->send('secret content') }) });
  is_deeply handshake(Test::Mojo->new($app), '/ws'), [0, 403], 'refused, and not upgraded';
};

subtest 'a custom refusal hook never lets the request through' => sub {
  my %hooks = (
    nothing => [sub { }, 403, qr/not available/],
    render  => [sub { $_[0]->render(text => 'go away') }, 403, qr/go away/],
    status  => [sub { $_[0]->render(text => 'go away', status => 451) }, 451, qr/go away/],
    redirect => [sub { $_[0]->redirect_to('/sorry') }, 302, qr/^\z/],
    later    => [
      sub {
        my $c = shift->render_later;
        Mojo::IOLoop->timer(0.05 => sub { $c->render(text => 'later') });
      },
      403,
      qr/later/
    ],
    failing  => [sub { die "view missing\n" }, 500, qr/./],
  );
  for my $name (sort keys %hooks) {
    my ($hook, $status, $content) = @{$hooks{$name}};
    my $ran = 0;

    my $app = app_with(fake_api(), block => ['DE'], on_block => $hook);
    $app->routes->get('/page' => sub { $ran++; secret($_[0]) });
    Test::Mojo->new($app)->get_ok('/page' => \%FROM)->status_is($status, "app $name")->content_like($content);

    my $route = app_with(fake_api());
    $route->routes->ipwho_block(['DE'], on_block => $hook)->get('/page' => sub { $ran++; secret($_[0]) });
    Test::Mojo->new($route)->get_ok('/page' => \%FROM)->status_is($status, "route $name")->content_like($content);

    is $ran, 0, "$name: the page did not run";
  }
};

subtest 'a refusal hook that calls continue still does not reach the page' => sub {
  my $ran  = 0;
  my $hook = sub { $_[0]->continue };

  my $app = app_with(fake_api(), block => ['DE'], on_block => $hook);
  $app->routes->get('/page' => sub { $ran++; secret($_[0]) });
  Test::Mojo->new($app)->get_ok('/page' => \%FROM)->content_unlike(qr/secret content/);

  my $route = app_with(fake_api());
  $route->routes->ipwho_block(['DE'], on_block => $hook)->get('/page' => sub { $ran++; secret($_[0]) });
  Test::Mojo->new($route)->get_ok('/page' => \%FROM)->status_is(403)->content_unlike(qr/secret content/);
  is $ran, 0;
};

subtest 'the plugin loads by either name' => sub {
  for my $name ('IPWho', 'Mojolicious::Plugin::IPWho') {
    my $app = Mojolicious->new;
    $app->plugin($name => {api_key => 'k'});
    ok $app->renderer->get_helper('ipwho'), $name;
  }
};

subtest 'a route rule without the lookup is an error, not a silent pass' => sub {
  my $ran = 0;
  my $app = app_with(fake_api());
  $app->routes->under(sub { delete $_[0]->stash->{'ipwho.info'}; 1 })->ipwho_block(['DE'])
    ->get('/page' => sub { $ran++; secret($_[0]) });
  Test::Mojo->new($app)->get_ok('/page' => \%FROM)->status_is(500);
  is $ran, 0;
};

sub dies_with {
  my ($pattern, $code) = @_;
  my $lived = eval { $code->(); 1 };
  ok !$lived, "refused: $pattern";
  like $@, $pattern unless $lived;
}

subtest 'setup mistakes fail at start' => sub {
  local $ENV{IPWHO_API_KEY};
  delete $ENV{IPWHO_API_KEY};
  my $load = sub {
    my %options = (api_key => 'k', @_);
    my $app     = Mojolicious->new;
    $app->log->level('fatal');
    $app->plugin(IPWho => \%options);
    return $app;
  };
  dies_with qr/IPWHO_API_KEY/,          sub { $load->(api_key => undef) };
  dies_with qr/IPWHO_API_KEY/,          sub { $load->(api_key => '  ') };
  dies_with qr/line breaks/,            sub { $load->(api_key => "a\nb") };
  dies_with qr/unknown option: blocks/, sub { $load->(blocks => ['DE']) };
  for my $bad (
    [timeout     => 0],  [timeout     => 1500],  [timeout  => 'soon'], [cache_ttl => -1],
    [max_entries => 0],  [max_entries => 1.5],   [client_ip => 'x-real-ip'],
    [skip        => 1],  [on_error    => 'log'], [ua        => 'curl']
    )
  {
    my ($name, $value) = @$bad;
    dies_with qr/\b$name\b/, sub { $load->($name => $value) };
  }
  dies_with qr/array reference/, sub { $load->(block => 'DE') };
  dies_with qr/two-letter/,      sub { $load->(block => ['Germany']) };
  dies_with qr/GB/,              sub { $load->(block => ['uk']) };
  dies_with qr/not a country/,   sub { $load->(block => ['EU']) };
  dies_with qr/empty/,           sub { $load->(allow => []) };
  dies_with qr/unknown must/,    sub { $load->(block => ['DE'], unknown => 'deny') };
  dies_with qr/status/,          sub { $load->(block => ['DE'], status => 'no') };
  dies_with qr/on_block/,        sub { $load->(block => ['DE'], on_block => '/sorry') };
  dies_with qr/go with/,         sub { $load->(status => 451) };

  my $r = $load->()->routes;
  dies_with qr/GB/,             sub { $r->ipwho_block(['UK']) };
  dies_with qr/empty/,          sub { $r->ipwho_allow([]) };
  dies_with qr/unknown option/, sub { $r->ipwho_block(['DE'], staus => 451) };
};

done_testing;
