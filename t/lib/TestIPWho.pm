# A stand-in for the API on this machine, and an application that uses the
# plugin. No key, no network.
package TestIPWho;
use Mojo::Base -strict;

use Exporter qw(import);
use Mojo::File qw(curfile);
use Mojo::Server::Daemon;
use Mojo::UserAgent;
use Mojolicious;

our @EXPORT = qw(app_with australia fake_api germany);

# A reply captured from GET /ip/91.0.0.1?get=geoLocation,timezone,currency,security
my $GERMANY = curfile->dirname->dirname->child('reply-91.0.0.1.json')->slurp;

# Servers must outlive the application that calls them.
my @DAEMONS;

sub germany   {$GERMANY}
sub australia { (my $body = $GERMANY) =~ s/"countryCode":"DE"/"countryCode":"AU"/; $body }

# `reply` renders the answer. It gets the controller and the number of the call.
sub fake_api {
  my %args = @_;
  my $reply = $args{reply} // sub { $_[0]->render(data => $GERMANY, format => 'json') };
  my (@calls, @urls);

  my $api = Mojolicious->new;
  $api->log->level('fatal');
  $api->routes->any(
    '/*everything' => sub {
      my $c = shift;
      push @calls,
        {
        path => $c->req->url->path->to_string,
        get  => $c->req->url->query->param('get'),
        key  => $c->req->headers->header('X-API-Key'),
        ua   => $c->req->headers->user_agent
        };
      $reply->($c, scalar @calls);
    }
  );

  my $ua     = Mojo::UserAgent->new;
  my %daemon = (app => $api, listen => ['http://127.0.0.1'], silent => 1);
  $daemon{ioloop} = $args{ioloop} if $args{ioloop};
  my $daemon = Mojo::Server::Daemon->new(%daemon)->start;
  my $port   = $daemon->ports->[0];
  push @DAEMONS, $daemon;

  # The plugin's own request, sent here in place of the real API.
  $ua->on(
    start => sub {
      my (undef, $tx) = @_;
      push @urls, $tx->req->url->to_string;
      $tx->req->url->scheme('http')->host('127.0.0.1')->port($port);
    }
  );
  return {ua => $ua, calls => \@calls, urls => \@urls};
}

# An application that answers "/" with what $c->ipwho holds.
sub app_with {
  my ($api, %options) = @_;
  my $app = Mojolicious->new;
  $app->log->level('fatal');
  $app->secrets(['test']);
  $app->plugin(IPWho => {api_key => 'test-key', ua => $api->{ua}, on_error => sub { }, %options});
  $app->routes->any('/' => sub { $_[0]->render(json => $_[0]->ipwho) });
  return $app;
}

1;
