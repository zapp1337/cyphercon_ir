package Device::SerialPort;
# Stand-in for Device::SerialPort used by the repeatable runs of the emulation harness (see ../HarnessDet.pm).
# With HARNESS_DET unset it is lib/Device/SerialPort.pm unchanged in behaviour: a unix socket and a real read
# timeout. With HARNESS_DET set the exchange with the emulator is synchronous, so that nothing depends on how
# fast either side runs:
#   server -> emulator   every write() is one frame: 4-byte big-endian length, then the bytes
#   emulator -> server   frames of: 1 byte kind, 4-byte big-endian length, then the bytes.
#                        kind "A" answers a write (always sent, possibly empty); kind "U" is unsolicited data.
#   write()  sends its frame and waits for the "A" frame; the bytes of every frame received go to a buffer
#   read(n)  first takes in any frames that have already arrived, then returns up to n buffered bytes; with an
#            empty buffer it returns (0, "") at once and moves the virtual clock by one read timeout.
use strict;
use warnings;
use IO::Socket::UNIX;
use IO::Select;
use File::Basename qw(basename);

our $VERSION = '0.0-harness-det';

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
        det     => ($ENV{HARNESS_DET} ? 1 : 0),
        buf     => '',
    }, $class;
    return $self;
}

# configuration calls the server makes; nothing to do for a socket
sub baudrate { 1 } sub databits { 1 } sub stopbits { 1 } sub handshake { 1 } sub binary { 1 }
sub parity_enable { 1 } sub parity { 1 } sub debug { 1 } sub read_char_time { 1 }
sub read_const_time { 1 } sub buffers { 1 } sub write_settings { 1 }

sub _closed {
    print "harness: emulator closed the port, exiting\n";
    exit(0);
}

sub _exact {
    my ($self, $n) = @_;
    my $buf = '';
    while (length($buf) < $n) {
        my $got = sysread($self->{sock}, $buf, $n - length($buf), length($buf));
        _closed() if !defined($got) || $got == 0;
    }
    return $buf;
}

sub _frame {
    my ($self) = @_;
    my ($kind, $n) = unpack('a1 N', $self->_exact(5));
    $self->{buf} .= $self->_exact($n) if $n;
    return $kind;
}

# Device::SerialPort::read returns (count, data) and gives up after the configured timeout
sub read {
    my ($self, $n) = @_;
    if ($self->{det}) {
        $self->_frame while $self->{sel}->can_read(0);
        if (length($self->{buf})) {
            my $out = substr($self->{buf}, 0, $n, '');
            return (length($out), $out);
        }
        { no warnings 'once'; $HarnessDet::MS += $HarnessDet::TICK; }
        return (0, '');
    }
    my $buf = '';
    if ($self->{sel}->can_read($self->{timeout})) {
        my $got = sysread($self->{sock}, $buf, $n);
        _closed() if !defined($got) || $got == 0;
        return ($got, $buf);
    }
    return (0, '');
}

sub _send {
    my ($self, $data) = @_;
    my $off = 0;
    while ($off < length($data)) {
        my $w = syswrite($self->{sock}, $data, length($data) - $off, $off);
        return $off unless defined $w;
        $off += $w;
    }
    return $off;
}

sub write {
    my ($self, $data) = @_;
    return $self->_send($data) unless $self->{det};
    my $msg = pack('N', length($data)) . $data;
    return 0 unless $self->_send($msg) == length($msg);
    1 while $self->_frame ne 'A';
    return length($data);
}

sub close { my ($self) = @_; close($self->{sock}); 1 }

1;
