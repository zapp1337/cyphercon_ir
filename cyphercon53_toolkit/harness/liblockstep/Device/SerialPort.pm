package Device::SerialPort;
# Stand-in for Device::SerialPort used by harness/lockstep.py: each read and write is one synchronous
# request to the driver. No real serial port is opened.
use strict;
use warnings;
use File::Basename qw(basename);
use Lockstep;

our $VERSION = '0.0-lockstep';
my %PORT = (ttyUSB0 => 0, ttyAMA0 => 1);

sub new {
    my ($class, $port) = @_;
    my $name = basename($port);
    die "lockstep: unknown port $port\n" unless exists $PORT{$name};
    Lockstep::rpc('O', $PORT{$name}, $port);
    return bless { port => $PORT{$name} }, $class;
}

sub baudrate { 1 } sub databits { 1 } sub stopbits { 1 } sub handshake { 1 } sub binary { 1 }
sub parity_enable { 1 } sub parity { 1 } sub debug { 1 } sub read_char_time { 1 }
sub read_const_time { 1 } sub buffers { 1 } sub write_settings { 1 }

sub read {
    my ($self, $n) = @_;
    my $buf = Lockstep::rpc('R', $self->{port}, pack('N', $n));
    if (length($buf) == 0) { $Lockstep::T += $Lockstep::DT; return (0, ''); }
    return (length($buf), $buf);
}

sub write {
    my ($self, $data) = @_;
    Lockstep::rpc('W', $self->{port}, $data);
    return length($data);
}

sub close { 1 }

1;
