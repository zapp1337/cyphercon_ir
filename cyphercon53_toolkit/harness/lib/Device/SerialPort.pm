package Device::SerialPort;
# Stand-in for Device::SerialPort used only by the emulation harness.
# Each "port" is a unix socket named after the device basename inside $ENV{HARNESS_DIR}.
use strict;
use warnings;
use IO::Socket::UNIX;
use IO::Select;
use File::Basename qw(basename);

our $VERSION = '0.0-harness';

sub new {
    my ($class, $port) = @_;
    my $path = $ENV{HARNESS_DIR} . '/' . basename($port) . '.sock';
    my $sock = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path)
        or die "harness: cannot connect $path: $!\n";
    binmode($sock);
    $sock->autoflush(1);
    my $self = bless {
        sock    => $sock,
        sel     => IO::Select->new($sock),
        timeout => ($ENV{HARNESS_READ_TIMEOUT} // 0.05),
    }, $class;
    return $self;
}

# configuration calls the server makes; nothing to do for a socket
sub baudrate { 1 } sub databits { 1 } sub stopbits { 1 } sub handshake { 1 } sub binary { 1 }
sub parity_enable { 1 } sub parity { 1 } sub debug { 1 } sub read_char_time { 1 }
sub read_const_time { 1 } sub buffers { 1 } sub write_settings { 1 }

# Device::SerialPort::read returns (count, data) and gives up after the configured timeout
sub read {
    my ($self, $n) = @_;
    my $buf = '';
    if ($self->{sel}->can_read($self->{timeout})) {
        my $got = sysread($self->{sock}, $buf, $n);
        if (!defined($got) || $got == 0) {
            print "harness: emulator closed the port, exiting\n";
            exit(0);
        }
        return ($got, $buf);
    }
    return (0, '');
}

sub write {
    my ($self, $data) = @_;
    my $off = 0;
    while ($off < length($data)) {
        my $w = syswrite($self->{sock}, $data, length($data) - $off, $off);
        return $off unless defined $w;
        $off += $w;
    }
    return $off;
}

sub close { my ($self) = @_; close($self->{sock}); 1 }

1;
