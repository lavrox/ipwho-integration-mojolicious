#!/usr/bin/env perl

# Run from the repository root:
#   cpanm --installdeps .
#   IPWHO_API_KEY=your-key MOJO_REVERSE_PROXY=1 perl -Ilib example/app.pl daemon
#   curl -H 'X-Forwarded-For: 91.0.0.1' http://127.0.0.1:3000/
# MOJO_REVERSE_PROXY=1 lets the header above stand in for a visitor's address
# while you test. In production, set it only behind your own proxy.
use Mojolicious::Lite -signatures;

plugin 'IPWho' => {skip => sub ($c) { $c->req->url->path->to_route eq '/favicon.ico' }};

get '/' => sub ($c) {
  my $info = $c->ipwho;
  $c->render(json => {map { $_ => $info->{$_} } qw(country_code currency timezone is_vpn is_tor error)});
};

# Refused for the listed countries.
app->routes->ipwho_block([split /,/, $ENV{BLOCKED_COUNTRIES} || 'AQ'])->get(
  '/shop' => sub ($c) {
    my $currency = $c->ipwho->{currency} || 'USD';
    $c->render(text => "Shop open. Prices in $currency.\n");
  }
);

# Only for Australia and New Zealand, and refused when the country is unknown.
app->routes->ipwho_allow(['AU', 'NZ'], unknown => 'block')->get(
  '/anz' => sub ($c) {
    $c->render(text => "Kia ora, and g'day.\n");
  }
);

app->start;
