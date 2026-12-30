# Mojolicious::Plugin::IPWho

IP geolocation plugin for [Mojolicious](https://mojolicious.org), using the [IPWho.org](https://www.ipwho.org) IP geolocation API. Add one line and each request carries the visitor's country, currency, time zone and VPN and Tor flags. Block or allow countries with one more.

Perl 5.26 or later and Mojolicious 9.56 or later (CI tests Perl 5.26 with Mojolicious 9.56, and Perl 5.42 with the current Mojolicious). Beyond Mojolicious it needs `IO::Socket::SSL` for HTTPS and, except on Windows, `Net::DNS::Native`.

Why 9.56: it is the Mojolicious security release of December 2026. Among other things, it fixes paths such as `/%61dmin` and static files such as `//admin/secret.txt` getting past access checks, partial routes matching in the middle of a path segment, and clients adding values to `X-Forwarded-For` in chunked trailing headers. Country rules and the visitor's address depend on these.

## Install

```bash
cpanm Mojolicious::Plugin::IPWho
```

Until the first release, install from GitHub: `cpanm https://github.com/lavrox/ipwho-integration-mojolicious.git`.

## Set up

Get an API key from the [free plan](https://www.ipwho.org/free-plan) (2,000 lookups a day, no card), and keep it on your server:

```bash
export IPWHO_API_KEY=your-key
```

The key is checked when the plugin is loaded, so your tests need one set too. Any value will do there: requests from your own machine are private, and nothing is sent for them.

## Use

```perl
use Mojolicious::Lite -signatures;

plugin 'IPWho';    # sets $c->ipwho. Behind your own proxy, see "Behind a proxy"

get '/' => sub ($c) {
  my $info = $c->ipwho;
  $c->render(json => {map { $_ => $info->{$_} } qw(country_code currency timezone is_vpn)});
};

# One route
app->routes->ipwho_block(['AQ'])->get('/shop' => sub ($c) { $c->render(text => 'shop') });

# A group: /members and everything below
my $members = app->routes->under('/members')->ipwho_allow(['AU', 'NZ']);
$members->get('/' => sub ($c) { $c->render(text => 'members') });

app->start;
```

In a full application, call `$self->plugin('IPWho')` in `startup` and use `$self->routes` in the same way.

## What `$c->ipwho` holds

For the address `91.0.0.1`:

| Field | Example | |
| --- | --- | --- |
| `ip` | `"91.0.0.1"` | The public address that was looked up. |
| `country_code` | `"DE"` | Two-letter country code. |
| `country` | `"Germany"` | |
| `is_eu` | true | Is the country in the EU. |
| `currency` | `"EUR"` | The currency of the country. |
| `timezone` | `"Europe/Berlin"` | IANA time zone name. |
| `is_vpn` | false | VPN flag. |
| `is_tor` | false | Tor flag. |
| `data` | `{geoLocation, timezone, currency, security}` | The API's reply, with its own key names (for example `postal_Code`). |
| `error` | `undef` | Why there is no answer, if there is none. |

Any field can be `undef`. Region and city in `data` often are. True and false are JSON booleans, so `render(json => ...)` sends them as such. Location from an IP address is an estimate, and a visitor using a VPN can appear to be in another country. The VPN and Tor flags are basic signals, not a fraud check.

## Block or allow countries

For the whole application:

```perl
plugin 'IPWho' => {block => ['AQ']};                       # 403 for these
plugin 'IPWho' => {block => ['AQ'], status => 451};        # your own status
plugin 'IPWho' => {allow => ['AU'], unknown => 'block'};   # only these
plugin 'IPWho' => {
  block    => ['AQ'],
  on_block => sub ($c) { $c->redirect_to('https://example.com/not-available') }    # your own response
};
```

For some routes, `ipwho_block` and `ipwho_allow` work like `under`, with the same `unknown`, `status` and `on_block`:

```perl
my $r = app->routes;
$r->ipwho_block(['AQ'], status => 451)->get('/shop' => sub ($c) { $c->render(text => 'shop') });
```

What a rule covers:

- An app-wide rule runs before static files, routes, unknown paths, mounted applications and WebSocket handshakes. A response made by an `around_dispatch` hook registered before the plugin, or by a proxy or web server in front of the app, is not covered.
- A route rule covers the routes under it. Mojolicious serves static files before routing, so **a route rule does not cover a file in your `public` directory**: use an app-wide rule for those. A route defined earlier that answers the same path is not covered either.
- A refused WebSocket gets the status and is not upgraded.
- A mounted application that loads the plugin uses the outer application's answer when there is one (its own `client_ip` and `skip` are then not used). When the outer lookup was skipped or failed, it looks the visitor up itself.

**Load the plugin before your own `around_dispatch` hooks.** A lookup doesn't block, so in a hook registered before the plugin, `$next->()` returns before the action has run for a new visitor, and after it for one already cached. Hooks registered after the plugin run after the lookup, the same way every time.

A refusal is marked `Cache-Control: private, no-store`. If a CDN or page cache answers without running your app, your rules don't run, so don't let it cache the pages you guard.

## When there is no answer

**By default, a visitor whose country is unknown is let through**, by both block and allow lists. This includes the case where your daily lookups have run out. Pass `unknown => 'block'` to refuse unknown visitors instead. That also refuses visitors on your own machine or private network, and every new visitor while lookups can't be made.

A country that is already known stays known: if a later lookup for that address fails or is refused, the last answer is used.

A failed lookup never fails the request (an error thrown by your own `client_ip` or `skip` goes to Mojolicious' error handling). `$c->ipwho->{error}` says what happened:

| `error` | Meaning |
| --- | --- |
| `no_public_ip` | The address is private, local or missing. Nothing was sent. |
| `not_found` | The API does not recognise the address. |
| `skipped` | Your `skip` function returned true. |
| `timeout`, `network_error`, `bad_response`, `http_500`, `runtime_unavailable` and similar | The lookup failed. That address is tried again after a minute. |
| `invalid_api_key`, `missing_entitlement`, `rate_limit_exceeded`, `burst_limit_exceeded` and other [API refusals](https://www.ipwho.org/docs/gettingstarted/errors) (401, 403, 429) | The API refused. The plugin stops calling for a minute (a second for the burst limit), then tries again. |

At most 100 lookups are in flight in one process; a new address beyond that gets `network_error` with no call, and is tried on its next request.

Failures are written to the application log as warnings. Pass `on_error` to send them elsewhere. Your key is never in them.

## Behind a proxy

The plugin looks up `$c->tx->remote_address`, which reads `X-Forwarded-For` only when you have told Mojolicious about your proxy:

- **One proxy:** set `MOJO_REVERSE_PROXY=1`, or `proxy => 1` in the Hypnotoad settings, or start `daemon`/`prefork` with `-p`. The last entry of the header is used.
- **A chain of proxies:** set `MOJO_TRUSTED_PROXIES` (or Hypnotoad's `trusted_proxies`) to the addresses or networks your proxies are in. The first address from the right that is not one of them is used.

Too little, and every visitor looks like your proxy: they all get no country, or the proxy's country, and no error says so. Too much (a network you don't control, or `MOJO_REVERSE_PROXY` with no proxy in front), and a visitor can choose their own address and get past your rules. With no proxy, set neither.

On a host that puts the address in its own header, pass `client_ip`:

```perl
# Only if Cloudflare is in front.
plugin 'IPWho' => {client_ip => sub ($c) { $c->req->headers->header('CF-Connecting-IP') }};
```

The guide to [a visitor's real IP address](https://www.ipwho.org/guides/get-visitor-ip-address) covers common hosts.

## Lookups and caching

Lookups don't block the event loop: other requests are handled while one waits. Without `Net::DNS::Native` (Windows), finding the address of `api.ipwho.org` does block, and after a timeout no new lookups are made for 5 seconds. Under PSGI or CGI there is no event loop, so the worker waits for the lookup, up to `timeout`; through an HTTPS proxy there, the limit applies to the proxy's `CONNECT` and to the request separately.

Each new visitor address uses one lookup (IPv6 addresses in the same /64 share one). The answer is kept in memory for 24 hours, and requests that arrive together share one lookup. A restart empties the cache, and each process keeps its own. Bots have IP addresses too, so count their traffic when you choose a plan.

The lookup runs before static files. Use `skip` if you don't want one for them.

## Options

| Option | Default | |
| --- | --- | --- |
| `api_key` | `$ENV{IPWHO_API_KEY}` | Sent in the `X-API-Key` header, never in the URL. |
| `timeout` | `1.5` | Seconds a request waits for a lookup. |
| `cache_ttl` | `86400` (24 hours) | Seconds an answer is kept. |
| `max_entries` | `10000` | Most addresses kept in memory. |
| `client_ip` | `$c->tx->remote_address` | Code reference, given `$c`. Where the visitor's address comes from. |
| `skip` | none | Code reference, given `$c`. Return true to make no lookup, for example when `$c->req->url->path->to_route eq '/health'`. Country rules then treat the country as unknown. |
| `on_error` | a log warning | Code reference, given `{code, status, message}`. |
| `ua` | a new `Mojo::UserAgent` | For tests or your own proxy settings. The plugin sets its redirect, TLS check and time limits. |
| `block`, `allow`, `unknown`, `status`, `on_block` | none | The app-wide rule. |

`client_ip` and `skip` must return a value, not a promise.

`Mojo::UserAgent`'s own environment variables still apply where the plugin doesn't set the value, for example `MOJO_PROXY`. Don't set `MOJO_CLIENT_DEBUG` in production: it prints requests with their headers, **including your key**.

## Privacy

The plugin sends visitors' IP addresses to IPWho.org. IP addresses can be personal data, so say so in your privacy notice.

## Links

- [IPWho.org](https://www.ipwho.org)
- [Free API key](https://www.ipwho.org/free-plan)
- [API documentation](https://www.ipwho.org/docs)
- [Source](https://github.com/lavrox/ipwho-integration-mojolicious)

Built and run by [Lavrox](https://lavrox.com). MIT licence.
