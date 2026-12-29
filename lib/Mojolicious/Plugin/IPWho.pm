package Mojolicious::Plugin::IPWho;
use Mojo::Base 'Mojolicious::Plugin';

use Carp qw(croak);
use Mojo::IOLoop;
use Mojo::IOLoop::Client;
use Mojo::IOLoop::TLS;
use Mojo::JSON qw(decode_json);
use Mojo::Promise;
use Mojo::UserAgent;
use Mojolicious::Plugin::IPWho::Address qw(cache_key public_ip);
use Scalar::Util qw(blessed);
use Storable qw(dclone);
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

our $VERSION = '0.1.0';

# Name lookups can hold a thread each, so a stuck resolver can't pile them up.
our $MAX_IN_FLIGHT = 100;

# Mistakes in the settings are reported where the plugin was loaded.
our @CARP_NOT = qw(Mojolicious::Plugins Mojolicious);

my $API_URL = 'https://api.ipwho.org/ip/';
my $FIELDS  = 'geoLocation,timezone,currency,security';
my $REFUSAL = 'Sorry, this is not available in your country.';

my %OPTIONS
  = map { $_ => 1 } qw(api_key timeout cache_ttl max_entries client_ip skip on_error ua block allow unknown status on_block);

sub register {
  my ($self, $app, $conf) = @_;
  $conf //= {};

  my @unknown = sort grep { !$OPTIONS{$_} } keys %$conf;
  croak "ipwho: unknown option: @unknown" if @unknown;

  my $key = $conf->{api_key} // $ENV{IPWHO_API_KEY} // '';
  $key =~ s/^\s+|\s+\z//g;
  croak 'ipwho: set IPWHO_API_KEY or pass api_key. Free key: https://www.ipwho.org/free-plan'
    unless length $key && !ref $key;
  croak 'ipwho: api_key must be printable characters with no spaces or line breaks' unless $key =~ /^[\x21-\x7e]+\z/;

  my $timeout     = _number($conf, 'timeout',     1.5,    0.001, 60);
  my $cache_ttl   = _number($conf, 'cache_ttl',   86_400, 0,     31_536_000);
  my $max_entries = _number($conf, 'max_entries', 10_000, 1,     10_000_000);
  croak 'ipwho: max_entries must be a whole number' unless $max_entries == int $max_entries;

  for my $name (qw(client_ip skip on_error on_block)) {
    croak "ipwho: $name must be a code reference" if defined $conf->{$name} && ref $conf->{$name} ne 'CODE';
  }

  my @rules;
  my %rule_options = map { exists $conf->{$_} ? ($_ => $conf->{$_}) : () } qw(unknown status on_block);
  for my $type (qw(block allow)) {
    push @rules, _rule($type, $type eq 'allow', $conf->{$type}, \%rule_options) if exists $conf->{$type};
  }
  croak 'ipwho: unknown, status and on_block go with block or allow' if %rule_options && !@rules;

  # Mojo::UserAgent needs this for HTTPS, and Mojolicious doesn't depend on it.
  croak 'ipwho: install IO::Socket::SSL (2.009 or later) for HTTPS' unless Mojo::IOLoop::TLS->can_tls;

  my $ua = $conf->{ua} // Mojo::UserAgent->new;
  croak 'ipwho: ua must be a Mojo::UserAgent' unless blessed $ua && $ua->isa('Mojo::UserAgent');

  # Set here, so that MOJO_MAX_REDIRECTS, MOJO_INSECURE and the like can't
  # change them: a redirect would send the key header on to another server.
  $ua->max_redirects(0)->insecure(0)->max_response_size(1_048_576);
  $ua->connect_timeout($timeout)->inactivity_timeout($timeout)->request_timeout($timeout);

  my $log = $app->log;
  %$self = (
    key          => $key,
    ua           => $ua,
    timeout      => $timeout,
    cache_ttl    => $cache_ttl,
    max_entries  => $max_entries,
    client_ip    => $conf->{client_ip},
    skip         => $conf->{skip},
    on_error     => $conf->{on_error} // sub { $log->warn($_[0]{message}) },
    rules        => \@rules,
    cache        => {},       # cache key -> {value, known, expires, seq}
    queue        => [],       # [seq, cache key], oldest first
    seq          => 0,
    waiting      => {},       # cache key -> promise of the lookup under way
    paused_until => 0,
    paused_code  => undef,    # why no calls are being made
    warned       => 0,
  );

  $app->helper(ipwho => sub { $_[0]->stash->{'ipwho.info'} });

  $app->hook(around_dispatch => sub { $self->_dispatch(@_) });

  # A refused request runs no action, whatever a hook or a route did next.
  $app->hook(
    around_action => sub {
      my ($next, $c) = @_;
      return undef if $c->stash->{'ipwho.refused'};
      return $next->();
    }
  );

  for my $type (qw(block allow)) {
    $app->routes->add_shortcut(
      "ipwho_$type" => sub {
        my ($route, $codes, %options) = @_;
        my $rule = _rule("ipwho_$type", $type eq 'allow', $codes, \%options);
        return $route->under('/' => sub { $self->_passes($_[0], $rule) });
      }
    );
  }
}

sub _number {
  my ($conf, $name, $default, $least, $most) = @_;
  my $value = exists $conf->{$name} ? $conf->{$name} : $default;
  croak "ipwho: $name must be a number from $least to $most"
    unless defined $value
    && !ref $value
    && $value =~ /^(?:\d+(?:\.\d+)?|\.\d+)\z/a
    && $value >= $least
    && $value <= $most;
  return 0 + $value;
}

# One block or allow list: which visitors it refuses, and how.
sub _rule {
  my ($name, $allow, $codes, $options) = @_;
  croak "ipwho: $name takes an array reference of two-letter country codes" unless ref $codes eq 'ARRAY';

  my %codes;
  for my $value (@$codes) {
    croak "ipwho: $name: a country code is not a string" unless defined $value && !ref $value;
    (my $code = uc $value) =~ s/^\s+|\s+\z//g;
    next unless length $code;
    croak qq{ipwho: $name: use "GB" for the United Kingdom} if $code eq 'UK';
    croak qq{ipwho: $name: "EU" is not a country. List each one, or check \$c->ipwho->{is_eu}} if $code eq 'EU';
    croak qq{ipwho: $name: "$value" is not a two-letter country code} unless $code =~ /^[A-Z]{2}\z/;
    $codes{$code} = 1;
  }
  croak "ipwho: $name: the list is empty, which would block every country" if $allow && !%codes;

  my %left     = %$options;
  my $unknown  = delete $left{unknown} // 'allow';
  my $status   = delete $left{status}  // 403;
  my $on_block = delete $left{on_block};
  croak "ipwho: $name: unknown option: @{[sort keys %left]}"      if %left;
  croak qq{ipwho: $name: unknown must be "allow" or "block"}     unless $unknown eq 'allow' || $unknown eq 'block';
  croak "ipwho: $name: status must be from 200 to 599"           unless $status =~ /^[2-5]\d\d\z/a;
  croak "ipwho: $name: on_block must be a code reference"        if defined $on_block && ref $on_block ne 'CODE';

  return {allow => $allow, codes => \%codes, unknown => $unknown, status => $status, on_block => $on_block};
}

sub _dispatch {
  my ($self, $next, $c) = @_;

  # An application mounted inside one that already has an answer. One that was
  # skipped or failed is not reused: this application's rules need their own.
  my $outer = $c->stash->{'ipwho.info'};
  return $self->_proceed($next, $c) if $outer && !defined $outer->{error};

  my $found = $self->_resolve($c);
  unless (blessed $found) {
    $c->stash->{'ipwho.info'} = $found;
    return $self->_proceed($next, $c);
  }

  # Wait without blocking: this returns now, and the rest of the dispatch runs
  # when the lookup is done.
  my $tx = $c->tx;
  my $http = $tx->is_websocket ? $tx->handshake : $tx;
  $found->then(
    sub {
      return if $http->is_finished;    # the visitor has gone
      $c->stash->{'ipwho.info'} = shift;
      $self->_proceed($next, $c);
    }
  )->catch(sub { $c->helpers->reply->exception(shift) });
  return;
}

# The app-wide rules come before static files and routes.
sub _proceed {
  my ($self, $next, $c) = @_;
  for my $rule (@{$self->{rules}}) {
    return unless $self->_passes($c, $rule);
  }
  return $next->();
}

# True when the request may go on. Otherwise the refusal has been rendered.
sub _passes {
  my ($self, $c, $rule) = @_;
  my $info = $c->stash->{'ipwho.info'} or die "ipwho: a country rule ran without the lookup\n";

  my $code = $info->{country_code};
  my $refused
    = !defined $code ? $rule->{unknown} eq 'block'
    : $rule->{allow} ? !$rule->{codes}{uc $code}
    :                  $rule->{codes}{uc $code};
  return 1 unless $refused;

  my $stash = $c->stash;
  $stash->{'ipwho.refused'} = 1;
  $c->res->code($rule->{status});
  $c->res->headers->cache_control('private, no-store');

  if (my $hook = $rule->{on_block}) {
    delete $stash->{'mojo.rendered'};
    $hook->($c);

    # It answered, or said it will with render_later.
    return 0 if $stash->{'mojo.rendered'};
  }
  $c->render(text => $REFUSAL, status => $rule->{status});
  return 0;
}

# A hook's answer is needed at once. A promise would count as true.
sub _now_value {
  my ($value, $name) = @_;
  die "ipwho: $name must return a value, not a promise\n" if blessed $value && $value->can('then');
  return $value;
}

# The visitor's information, or a promise of it.
sub _resolve {
  my ($self, $c) = @_;
  if (my $skip = $self->{skip}) {
    return _info(undef, undef, 'skipped') if _now_value(scalar $skip->($c), 'skip');
  }

  # remote_address follows Mojolicious' reverse_proxy and trusted_proxies.
  my $address
    = $self->{client_ip} ? _now_value(scalar $self->{client_ip}->($c), 'client_ip') : $c->tx->remote_address;
  my $ip = public_ip($address);
  unless (defined $ip) {

    # A forwarded request with no public address usually means a proxy setting
    # is wrong, and then no visitor's country is ever known.
    if (!$self->{warned} && defined $c->req->headers->header('X-Forwarded-For')) {
      $self->{warned} = 1;
      $self->_report('no_public_ip', undef,
        "no public address for a forwarded request. Check Mojolicious' trusted_proxies setting, or client_ip.");
    }
    return _info(undef, undef, 'no_public_ip');
  }

  my $found = $self->_find($ip);
  return $found->then(sub { _own(shift, $ip) }) if blessed $found;
  return _own($found, $ip);
}

# Each request gets its own copy, so changing it can't change the cache.
# Addresses in one IPv6 block share an answer, so the visitor's own goes on it.
sub _own {
  my ($info, $ip) = @_;
  return {%$info, ip => $ip, data => defined $info->{data} ? dclone($info->{data}) : undef};
}

sub _time { clock_gettime(CLOCK_MONOTONIC) }

sub _find {
  my ($self, $ip) = @_;
  my $id    = cache_key($ip);
  my $entry = $self->{cache}{$id};
  return $entry->{value}       if $entry && $entry->{expires} > _time();
  return $self->{waiting}{$id} if $self->{waiting}{$id};    # one lookup for all who ask

  # The last real answer. It is used when a new lookup can't be made, so a
  # failure doesn't turn a known country into an unknown one.
  my $known = $entry ? $entry->{known} : undef;
  return $known // _info(undef, undef, $self->{paused_code}) if $self->{paused_until} > _time();
  return $known // _info(undef, undef, 'network_error')       if keys %{$self->{waiting}} >= $MAX_IN_FLIGHT;

  my $ua = $self->{ua};
  my $tx = $ua->build_tx(
    GET => "$API_URL$ip?get=$FIELDS" => {
      'X-API-Key'  => $self->{key},
      'User-Agent' => "ipwho-mojolicious/$VERSION",
      'Accept'     => 'application/json'
    }
  );

  # Under PSGI or CGI no event loop is running to wait on, so the worker waits.
  unless (Mojo::IOLoop->is_running) {
    my $done = eval { $ua->start($tx) };
    return $self->_settle($done, $id, $known);
  }

  my $promise = Mojo::Promise->new;
  $self->{waiting}{$id} = $promise;
  my ($timer, $finished);
  my $finish = sub {
    my ($done, $why) = @_;
    return if $finished++;
    Mojo::IOLoop->remove($timer) if $timer;
    delete $self->{waiting}{$id};
    $promise->resolve($self->_settle($done, $id, $known, $why));
  };

  # Through an HTTPS proxy, Mojo::UserAgent starts a new request timer after
  # CONNECT, so the limit on the whole call is kept here.
  $timer = Mojo::IOLoop->timer($self->{timeout} => sub { $finish->(undef, 'Request timeout') });
  $finish->(undef) unless eval {
    $ua->start($tx => sub { $finish->($_[1]) });
    1;
  };
  return $promise;
}

# Turns a finished request into information, caches it, and reports a failure.
# Never dies: visitors are waiting on it.
sub _settle {
  my ($self, $tx, $id, $known, $why) = @_;

  my ($result, $ttl, $answered, $failure);
  unless (
    eval {
      ($result, $ttl, $answered, $failure) = $self->_read($tx, $why);
      1;
    }
    )
  {
    ($result, $ttl, $answered, $failure) = (_info(undef, undef, 'bad_response'), 60, 0, ['bad_response']);
  }

  # Called outside the eval, with no request or error object in it.
  $self->_report(@$failure) if $failure;

  $known = $result if $answered;
  my $value = $known // $result;
  $self->_store($id, {value => $value, known => $known, expires => _time() + $ttl});
  return $value;
}

# Returns (information, seconds to keep it, whether it is an answer, failure).
sub _read {
  my ($self, $tx, $why) = @_;
  my $failed = sub {
    my ($code, $ttl, $status) = @_;
    return (_info(undef, undef, $code), $ttl, 0, [$code, $status]);
  };

  my $error  = $tx ? $tx->error : {message => $why // 'not sent'};
  my $status = $tx ? $tx->res->code : undef;
  if (!$status || ($error && !$error->{code})) {
    my $message = $error ? $error->{message} : '';
    my $code    = $message =~ /timeout/i ? 'timeout' : 'network_error';

    # Without Net::DNS::Native a name lookup blocks, and no time limit can cut
    # it short, so after these new addresses are left alone for a few seconds.
    $self->_pause(5, $code) if !Mojo::IOLoop::Client->can_nnr && ($code eq 'timeout' || $message =~ /resolve/i);
    return $failed->($code, 60);
  }

  my $body = eval { decode_json($tx->res->body) };
  my $data = _field($body, 'data');
  if ($status == 200 && _is_true(_field($body, 'success')) && ref $data eq 'HASH') {

    # current_time is the time of the lookup; kept in a cache it would be wrong.
    delete $data->{timezone}{current_time} if ref $data->{timezone} eq 'HASH';
    return (_info(undef, $data, undef), $self->{cache_ttl}, 1, undef);
  }

  # Only the API's own "no such address" reply counts. Any other 404 (a proxy or
  # routing fault) is a failure that is tried again.
  return (_info(undef, undef, 'not_found'), $self->{cache_ttl}, 1, undef)
    if $status == 404 && _is_false(_field($body, 'success'));

  my $code = _string(_field($body, 'error')) // ($status == 200 ? 'bad_response' : "http_$status");
  if ($status == 401 || $status == 403 || $status == 429) {
    $self->_pause($code eq 'burst_limit_exceeded' ? 1 : 60, $code);
    return $failed->($code, 0, $status);
  }
  return $failed->($code, 60, $status);
}

# A short pause arriving late must not cut a longer one.
sub _pause {
  my ($self, $seconds, $code) = @_;
  my $until = _time() + $seconds;
  @$self{qw(paused_until paused_code)} = ($until, $code) if $until > $self->{paused_until};
}

sub _store {
  my ($self, $id, $entry) = @_;
  my ($cache, $queue) = @$self{qw(cache queue)};

  $entry->{seq} = ++$self->{seq};
  $cache->{$id} = $entry;
  push @$queue, [$entry->{seq}, $id];

  while (keys %$cache > $self->{max_entries}) {
    my ($seq, $oldest) = @{shift @$queue};
    delete $cache->{$oldest} if $cache->{$oldest} && $cache->{$oldest}{seq} == $seq;
  }

  # An address stored again leaves its old place behind; clear those out.
  @$queue = grep { $cache->{$_->[1]} && $cache->{$_->[1]}{seq} == $_->[0] } @$queue
    if @$queue > 2 * $self->{max_entries};
}

sub _report {
  my ($self, $code, $status, $message) = @_;
  $message //= "lookup failed ($code" . ($status ? ", HTTP $status" : '') . ')';

  # A broken logger must not break the request, now or later.
  local $@;
  eval {
    my $result = $self->{on_error}->({code => $code, status => $status, message => "ipwho: $message"});
    $result->catch(sub { }) if blessed $result && $result->can('catch');
  };
}

sub _field {
  my ($hash, $name) = @_;
  return ref $hash eq 'HASH' ? $hash->{$name} : undef;
}

sub _string {
  my $value = shift;
  return defined $value && !ref $value && length $value ? $value : undef;
}

sub _is_flag { blessed $_[0] && $_[0]->isa('JSON::PP::Boolean') }
sub _is_true  { _is_flag($_[0]) && !!$_[0] }
sub _is_false { _is_flag($_[0]) && !$_[0] }
sub _flag     { return _is_flag($_[0]) ? $_[0] : undef }

# What $c->ipwho returns.
sub _info {
  my ($ip, $data, $error) = @_;
  my $geo      = _field($data, 'geoLocation');
  my $security = _field($data, 'security');
  my $code     = _string(_field($geo, 'countryCode'));
  return {
    ip           => $ip,
    country_code => $code,
    country      => _string(_field($geo, 'country')),

    # With no country the API can still say is_in_eu: true, so it is not trusted.
    is_eu    => defined $code ? _flag(_field($geo, 'is_in_eu')) : undef,
    currency => _string(_field(_field($data, 'currency'), 'code')),
    timezone => _string(_field(_field($data, 'timezone'), 'time_zone')),
    is_vpn   => _flag(_field($security, 'isVpn')),
    is_tor   => _flag(_field($security, 'isTor')),
    data     => $data,
    error    => $error
  };
}

1;

=encoding utf8

=head1 NAME

Mojolicious::Plugin::IPWho - IPWho.org IP geolocation for Mojolicious

=head1 SYNOPSIS

  use Mojolicious::Lite -signatures;

  plugin 'IPWho';    # key from the IPWHO_API_KEY environment variable

  get '/' => sub ($c) {
    $c->render(json => $c->ipwho);
  };

  app->routes->ipwho_block(['AQ'])->get('/shop' => sub ($c) { $c->render(text => 'shop') });

  my $members = app->routes->under('/members')->ipwho_allow(['AU', 'NZ']);
  $members->get('/' => sub ($c) { $c->render(text => 'members') });

  app->start;

=head1 DESCRIPTION

Looks up each visitor's IP address with the IP geolocation API of
L<IPWho.org|https://www.ipwho.org>, without blocking the event loop (see the
README for when a name lookup or a PSGI server does block). C<< $c->ipwho >>
holds the country, currency, time zone and VPN and Tor flags, and countries can
be blocked or allowed for the whole application or for some routes.

A failed lookup never fails the request.

=head1 OPTIONS

C<api_key>, C<timeout> (seconds, default 1.5), C<cache_ttl> (seconds, default
86400), C<max_entries> (default 10000), C<client_ip>, C<skip>, C<on_error>,
C<ua>, and for app-wide rules C<block>, C<allow>, C<unknown>, C<status> and
C<on_block>. Each is described in the README.

=head1 HELPERS

=head2 ipwho

  my $country_code = $c->ipwho->{country_code};

=head1 ROUTE SHORTCUTS

=head2 ipwho_block

  $r->ipwho_block(\@countries, %options)->get(...);

=head2 ipwho_allow

  $r->ipwho_allow(\@countries, %options)->get(...);

The options are C<unknown>, C<status> and C<on_block>.

=head1 METHODS

=head2 register

Called by L<Mojolicious/"plugin">.

=head1 LICENSE

MIT. Built and run by L<Lavrox|https://lavrox.com>.

=cut
