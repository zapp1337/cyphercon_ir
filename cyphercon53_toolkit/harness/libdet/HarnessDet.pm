package HarnessDet;
# Loaded after HarnessShim (perl -I libdet -I lib -MHarnessShim -MHarnessDet Vendo_server.pl) to make a run of the
# *unmodified* Vendo_server.pl repeatable, so that it can be compared byte for byte with the Python port
# (cyphercon_ir/vendo_server_py/vendo_server.py) driven by the same script (harness/pysim.py, tests/test_pyserver.py).
# Nothing in the server's own logic is touched. Three things are supplied from outside:
#   - rand: srand($ENV{HARNESS_SRAND}) once, before the script starts (the script never seeds it)
#   - the clock: time(), sleep() and Time::HiRes::time() read a virtual clock kept in integer milliseconds.
#     It moves only when a serial read finds nothing (by $ENV{HARNESS_VTICK_MS}, default 105: the real port's
#     read_const_time 100 + read_char_time 5) and in sleep(). With HARNESS_DET unset the real clock is used.
#   - the serial ports: libdet/Device/SerialPort.pm, a synchronous version of lib/Device/SerialPort.pm
use strict;
use warnings;
use Time::HiRes ();

our ($MS, $TICK);

BEGIN {
    $MS   = ($ENV{HARNESS_VEPOCH} // 1650000000) * 1000;
    $TICK = $ENV{HARNESS_VTICK_MS} // 105;
    if ($ENV{HARNESS_DET}) {
        *CORE::GLOBAL::time  = sub () { return int($HarnessDet::MS / 1000); };
        *CORE::GLOBAL::sleep = sub { $HarnessDet::MS += 1000 * $_[0]; return $_[0]; };
        no warnings 'redefine';
        *Time::HiRes::time = sub () { return $HarnessDet::MS / 1000; };
    }
    srand($ENV{HARNESS_SRAND}) if defined $ENV{HARNESS_SRAND} && $ENV{HARNESS_SRAND} ne '';
}

1;
