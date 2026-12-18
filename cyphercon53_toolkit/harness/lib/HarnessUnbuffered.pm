package HarnessUnbuffered;
# Loaded instead of HarnessShim when a server is started with Sim(shim=False): it only turns off output
# buffering so the harness can follow the server's log. No OS, shell or path shims. The serial ports are
# still the emulated ones (lib/Device/SerialPort.pm); no real device is opened.
use strict;
use warnings;

BEGIN {
    $| = 1;
}

1;
