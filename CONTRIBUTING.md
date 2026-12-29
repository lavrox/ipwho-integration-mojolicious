# Contributing to Mojolicious::Plugin::IPWho

Notes for maintainers. To use the plugin, see the [README](README.md).

## Development

```bash
cpanm --installdeps .
prove -l t/                    # real Mojolicious apps against a stand-in API
MOJO_NO_NNR=1 prove -l t/      # the same without Net::DNS::Native
perl Makefile.PL && make disttest
```

CI (`.github/workflows/ci.yml`) does the same on every pull request, with Perl 5.26 and Mojolicious 9.56 and with Perl 5.42 and the current Mojolicious, then installs the built archive and runs the example. Name the versions in the README if they change. CI has no API key and makes no calls to api.ipwho.org.

`t/reply-91.0.0.1.json` is a reply captured from the live API.

## Publishing to CPAN

It needs a [PAUSE](https://pause.perl.org) account. From a fresh clone of `main`: `perl Makefile.PL && make disttest && make dist`, then upload `Mojolicious-Plugin-IPWho-<version>.tar.gz` on PAUSE. Before the first release, delete the "Until the first release" line from the README.

The version is `$VERSION` in `lib/Mojolicious/Plugin/IPWho.pm`; the archive name and the `User-Agent` header follow it. A new file also goes in `MANIFEST`.

## Layout

`lib/Mojolicious/Plugin/IPWho.pm` (plugin, lookup, cache and rules) · `lib/Mojolicious/Plugin/IPWho/Address.pm` (IP addresses) · `t/` · `example/app.pl`.
