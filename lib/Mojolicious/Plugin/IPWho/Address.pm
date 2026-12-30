package Mojolicious::Plugin::IPWho::Address;
use Mojo::Base -strict;

use Exporter qw(import);
use Socket qw(AF_INET6 inet_pton);

our @EXPORT_OK = qw(cache_key public_ip);

# Private, local and reserved ranges have no location, and asking about them
# still uses a lookup, so these are not sent.
my @RESERVED = map { [_ipv4($_->[0]), $_->[1]] } (
  ['0.0.0.0',     8],  ['10.0.0.0',    8],  ['100.64.0.0',   10], ['127.0.0.0',  8],
  ['169.254.0.0', 16], ['172.16.0.0',  12], ['192.168.0.0',  16], ['192.0.0.0',  24],
  ['192.0.2.0',   24], ['198.18.0.0',  15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0',   4],  ['240.0.0.0',   4],
);

# The address as a number, or undef.
sub _ipv4 {
  my $ip = shift;
  my @n  = $ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\z/a or return undef;
  return undef if grep { $_ > 255 || /^0./ } @n;
  return ($n[0] << 24) | ($n[1] << 16) | ($n[2] << 8) | $n[3];
}

sub _public_ipv6 {
  my @g = @_;
  return 0 if !(grep {$_} @g[0 .. 6]) && $g[7] <= 1;                               # :: and ::1
  return 0 if $g[0] == 0x64 && $g[1] == 0xff9b && !(grep {$_} @g[2 .. 5]);         # 64:ff9b::/96
  return 0 if $g[0] == 0x2001 && $g[1] == 0x0db8;                                  # 2001:db8::/32
  return 0 if ($g[0] & 0xfe00) == 0xfc00;                                          # fc00::/7
  return 0 if ($g[0] & 0xffc0) == 0xfe80;                                          # fe80::/10
  return 0 if ($g[0] & 0xff00) == 0xff00;                                          # ff00::/8
  return 1;
}

# A public IP address in plain form, or undef.
sub public_ip {
  my $ip = shift;
  return undef unless defined $ip && !ref $ip && length $ip <= 100;
  $ip =~ s/^\s+|\s+\z//g;

  # Some load balancers add a port: 203.0.113.7:5555 or [2001:db8::1]:5555.
  $ip =~ s/^\[(.*)\](?::\d+)?\z/$1/;
  $ip =~ s/^([\d.]+):\d+\z/$1/;
  $ip =~ s/%.*//s;    # zone ID

  if (index($ip, ':') >= 0) {
    return undef unless $ip =~ /^[0-9A-Fa-f:.]+\z/;
    my $packed = inet_pton(AF_INET6, $ip) // return undef;
    my @g      = unpack 'n8', $packed;
    return _public_ipv6(@g) ? $ip : undef if (grep {$_} @g[0 .. 4]) || $g[5] != 0xffff;

    # An IPv4 address written as IPv6, in any spelling, is looked up as IPv4.
    $ip = join '.', $g[6] >> 8, $g[6] & 255, $g[7] >> 8, $g[7] & 255;
  }

  my $value = _ipv4($ip) // return undef;
  for my $range (@RESERVED) {
    my ($base, $bits) = @$range;
    return undef if $value >> (32 - $bits) == $base >> (32 - $bits);
  }
  return $ip;
}

# IPv4 addresses are cached one by one. IPv6 addresses are cached by their /64,
# the block one connection usually gets, so a visitor who changes address inside
# it doesn't use up a lookup each time.
sub cache_key {
  my $ip = shift;
  return $ip if index($ip, ':') < 0;
  my @g = unpack 'n8', inet_pton(AF_INET6, $ip);
  return join(':', map { sprintf '%x', $_ } @g[0 .. 3]) . '::/64';
}

1;
