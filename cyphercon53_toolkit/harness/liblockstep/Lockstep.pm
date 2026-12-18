package Lockstep;
# Loaded with -MLockstep in front of any copy of the vending server (harness/lockstep.py does this) to make a run
# repeatable without editing the server, so that two servers can be compared byte for byte:
#   - time(), sleep() and Time::HiRes::time() run on a virtual clock that only moves when a serial read
#     comes back empty (by LOCKSTEP_DT seconds) or the server sleeps
#   - rand() is a fixed linear congruential sequence seeded from LOCKSTEP_SEED
#     (with LOCKSTEP_REAL_RAND set: perl's own generator, seeded with srand(LOCKSTEP_SEED))
#   - every serial read and write is one synchronous request to the driver (liblockstep/Device/SerialPort.pm)
# No real serial port is opened.
use strict;
use warnings;
use Time::HiRes ();
use IO::Socket::UNIX;

our $T = 1_700_000_000.0;
our $DT = $ENV{LOCKSTEP_DT} // 0.1;
our $SOCK;
my $state = ($ENV{LOCKSTEP_SEED} // 1) & 0x7FFFFFFF;
our $RAND_CALLS = 0;

sub lcg {
    $state = ($state * 1103515245 + 12345) & 0x7FFFFFFF;
    return $state / 2147483648.0;
}

BEGIN {
    *CORE::GLOBAL::time  = sub () { return int($Lockstep::T); };
    *CORE::GLOBAL::sleep = sub (;$) { my $n = @_ ? $_[0] : 0; $Lockstep::T += $n; Lockstep::rpc('S', 0, pack('N', $n)); return $n; };
    if ($ENV{LOCKSTEP_REAL_RAND}) { srand($ENV{LOCKSTEP_SEED} // 1); }     # perl's own generator, seeded; rand() not replaced
    else { *CORE::GLOBAL::rand  = sub (;$) { my $n = (@_ && $_[0]) ? $_[0] : 1; $Lockstep::RAND_CALLS++; return $n * Lockstep::lcg(); }; }
    no warnings 'redefine';
    *Time::HiRes::time = sub () { return $Lockstep::T; };
}

sub conn {
    return $SOCK if $SOCK;
    $SOCK = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $ENV{LOCKSTEP_SOCK}) or die "lockstep: cannot connect: $!\n";
    binmode($SOCK);
    return $SOCK;
}

sub readn {
    my ($n) = @_;
    my $buf = '';
    while (length($buf) < $n) {
        my $got = sysread($SOCK, $buf, $n - length($buf), length($buf));
        if (!defined($got) || $got == 0) { print "lockstep: driver closed\n"; exit(0); }
    }
    return $buf;
}

# request: N len, then: op(1) port(1) T(double, 8) rand_calls(N) data.  reply: N len, then status(1) data
sub rpc {
    my ($op, $port, $data) = @_;
    conn();
    my $msg = $op . chr($port) . pack('d>', $T) . pack('N', $RAND_CALLS) . $data;
    my $out = pack('N', length($msg)) . $msg;
    my $off = 0;
    while ($off < length($out)) {
        my $w = syswrite($SOCK, $out, length($out) - $off, $off);
        die "lockstep: write failed: $!\n" unless defined $w;
        $off += $w;
    }
    my $len = unpack('N', readn(4));
    my $rep = readn($len);
    my $status = ord(substr($rep, 0, 1));
    if ($status == 1) { print "lockstep: end of scenario\n"; exit(0); }
    return substr($rep, 1);
}

1;
