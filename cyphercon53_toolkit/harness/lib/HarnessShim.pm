package HarnessShim;
# Loaded with -MHarnessShim so the *unmodified* upstream Vendo_server.pl runs on this machine:
#   - reports the OS as linux (the script refuses anything else)
#   - answers its two shell probes (ls /dev/ttyUSB*, udevadm) with canned output
#   - redirects the two hard-coded /home/pi paths to scratch copies
# Nothing in the server's own logic is touched.
use strict;
use warnings;
use Symbol qw(qualify_to_ref);
use DBI;

BEGIN {
    $^O = 'linux';
    $| = 1;

    *CORE::GLOBAL::readpipe = sub {
        my ($cmd) = @_;
        return "/dev/ttyUSB0\n" if $cmd =~ m{^ls /dev/ttyUSB};
        return qq{    ATTRS{serial}=="A6006ZRY"\n} if $cmd =~ m{^udevadm info};
        die "harness: unexpected shell command: $cmd\n";
    };

    *CORE::GLOBAL::open = sub (*;$@) {
        my $fh = qualify_to_ref(shift, scalar caller);
        if (@_ >= 2) {
            my ($mode, $path, @rest) = @_;
            $path = $ENV{HARNESS_KEYS} if defined $path && $path eq '/home/pi/Tymkrs_Cyphercon_2020_keys.txt';
            return CORE::open($fh, $mode, $path, @rest);
        }
        return CORE::open($fh, $_[0]);
    };

    no warnings 'redefine';
    my $orig = \&DBI::connect;
    *DBI::connect = sub {
        my ($class, $dsn, @rest) = @_;
        $dsn =~ s{/home/pi/cyphercon2022\.db}{$ENV{HARNESS_DB}};
        return $orig->($class, $dsn, @rest);
    };
}

1;
