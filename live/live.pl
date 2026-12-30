# One real lookup through the plugin, with its own user agent and API address.
use Mojo::Base -strict;

use Mojo::IOLoop;
use Mojo::UserAgent;
use Mojolicious;

sub check {
  unless (length($ENV{IPWHO_API_KEY} // '')) {
    say 'LIVE FAIL error=missing_key';
    return 1;
  }

  my $app = Mojolicious->new;
  $app->log->level('fatal');
  $app->secrets(['live-check']);
  $app->plugin(IPWho => {client_ip => sub {'91.0.0.1'}, timeout => 15, on_error => sub { }});

  my $info;
  $app->routes->get(
    '/' => sub {
      my $c = shift;
      $info = $c->ipwho;
      $c->render(text => 'ok');
    }
  );

  # On the shared event loop, so the plugin makes its usual non-blocking call.
  my $ua = Mojo::UserAgent->new;
  $ua->ioloop(Mojo::IOLoop->singleton);
  $ua->inactivity_timeout(30)->request_timeout(30);
  $ua->server->app($app);
  $ua->get('/');

  my ($country, $currency, $timezone, $error) = $info ? @$info{qw(country_code currency timezone error)} : ();
  if (defined $error
    || length($country // '') != 2
    || !length($currency // '')
    || !length($timezone // ''))
  {
    say 'LIVE FAIL error=', $error // 'missing_field';
    return 1;
  }
  say "LIVE OK country=$country currency=$currency timezone=$timezone";
  return 0;
}

my $status = eval { check() };
unless (defined $status) {
  say 'LIVE FAIL error=', ref($@) || 'exception';
  $status = 1;
}
exit $status;
