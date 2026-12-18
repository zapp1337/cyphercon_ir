#!/usr/bin/perl
# pyserver_tables.pl: the published Vendo_server.pl's own answers, line by line, as tables.
#
#   perl pyserver_tables.pl /path/to/Vendo_server.pl JOB INPUT_FILE > OUTPUT
#
# Nothing here re-implements the server. For each job the named lines (or a whole sub) are cut out of the
# published file as text, eval'ed, and run on every input in INPUT_FILE; one output line per input.
# tests/test_pyserver.py writes the inputs, runs the matching function of the Python port
# (cyphercon_ir/vendo_server_py/vendo_server.py) on the same inputs and compares every line.
#
# Values travel as JSON: {"t":"int","v":"-5"}, {"t":"float","d":"<the double's 8 bytes, little-endian, hex>"},
# {"t":"str","h":"<hex>"}, {"t":"undef"}. Byte strings travel as hex.
use strict;
use warnings;
use JSON::PP;
use B;
use Digest::MD5 qw(md5_hex);

my ($path, $job, $infile) = @ARGV;
die "usage: $0 Vendo_server.pl JOB INPUT_FILE\n" unless defined $job;
open(my $fh, '<', $path) or die "cannot open $path: $!";
my @SRC = <$fh>;
close($fh);
die "expected the 1953-line published file, got " . scalar(@SRC) . " lines" unless @SRC == 1953;

sub lines { my ($a, $b) = @_; $b //= $a; return join('', @SRC[$a - 1 .. $b - 1]); }
sub expect { my ($n, $re) = @_; $SRC[$n - 1] =~ $re or die "line $n does not match $re: $SRC[$n-1]"; }
sub cond { my ($n) = @_; my ($c) = $SRC[$n - 1] =~ /^\s*(?:\}els)?if\((.*)\)\{\s*$/ or die "line $n is not an if(...){"; return $c; }

my $json = JSON::PP->new->canonical->allow_nonref;
sub inputs { open(my $in, '<', $infile) or die "cannot open $infile: $!"; local $/; my $t = <$in>; close($in); return $json->decode($t); }
sub input_lines { open(my $in, '<', $infile) or die "cannot open $infile: $!"; my @l = <$in>; close($in); chomp(@l); return @l; }

sub dec {            # JSON value description -> perl scalar of exactly that kind
    my ($d) = @_;
    return undef if $d->{t} eq 'undef';
    return pack('H*', $d->{h}) if $d->{t} eq 'str';
    if ($d->{t} eq 'int') { my $s = $d->{v}; return 0 + $s; }          # digits only: an IV or UV
    return unpack('d<', pack('H*', $d->{d}));                           # the 8 bytes of the double: a pure NV
}
sub enc {            # perl scalar -> description (what kind of value perl holds, exactly)
    my ($v) = @_;
    return { t => 'undef' } unless defined $v;
    my $f = B::svref_2object(\$v)->FLAGS;
    if ($f & B::SVf_IOK()) { return { t => 'int', v => ($f & B::SVf_IVisUV()) ? sprintf('%u', $v) : sprintf('%d', $v) }; }
    if ($f & B::SVf_NOK()) { return { t => 'float', d => unpack('H*', pack('d<', $v)) }; }
    return { t => 'str', h => unpack('H*', $v) };
}
my @warn;
local $SIG{__WARN__} = sub { my $w = shift; $w =~ s/ at (?:\(eval \d+\)|\S+) line \d+//; $w =~ s/\.?\s*$//s; push @warn, $w; };   # keeps ", <IN> line N"
sub out { print $json->encode($_[0]), "\n"; }

# file-scope variables of the server that the cut text reads or writes
our (@vend_costs, %vend_inputs, @vend_row, @vend_col, %badge_info, $keypad_buffer, $creditH, $creditL, $temp,
     $checksum, @parts, $i, @keys, $line, $count, $rc, $badge_dump, @crypt, $vonceH, $vonceM, $vonceL, $sql, $error);

sub tables {         # lines 36-80 as published
    (my $t = join('', grep { !/^\s*#/ } map { $SRC[$_ - 1] } 36 .. 80)) =~ s/^my /our /mg;
    eval $t; die "tables: $@" if $@;
}

# ---------------------------------------------------------------------------------------------------------
if ($job eq 'cost') {                       # lines 436-437 on single values
    expect(436, qr/^\s*\$creditH = chr\(hex\(substr\(sprintf\("%04X",/);
    my $f = eval "sub { " . lines(436, 437) . " 1 }" or die $@;
    for my $d (@{ inputs() }) {
        @vend_costs = (dec($d)); %vend_inputs = (k => 0); $keypad_buffer = 'k'; @warn = ();
        my $ok = eval { $f->(); 1 };
        out($ok ? [ord($creditH), ord($creditL)] : ["died"]);
    }
}
elsif ($job eq 'cost_range') {              # lines 436-437 on every integer a..b: two bytes per value on stdout
    my $f = eval "sub { " . lines(436, 437) . " 1 }" or die $@;
    my ($a, $b) = @{ inputs() };
    %vend_inputs = (k => 0); $keypad_buffer = 'k';
    binmode(STDOUT);
    my $buf = '';
    for my $n ($a .. $b) { $vend_costs[0] = $n; $f->(); $buf .= $creditH . $creditL; if (length($buf) > 65536) { print $buf; $buf = ''; } }
    print $buf;
}
elsif ($job eq 'tables') {                  # lines 36-80: the four tables as data, and line 77 (commented out)
    tables();
    our @t77; (my $l77 = $SRC[76]) =~ s/^#my \@vend_costs/\@t77/ or die; eval $l77; die $@ if $@;
    out({ inputs => \%vend_inputs, costs => \@vend_costs, row => \@vend_row, col => \@vend_col, costs77 => \@t77 });
    # reads through the tables with indices the code never uses: what perl gives back
    for my $d (@{ inputs() }) { my $ix = dec($d); no warnings; out([enc($vend_costs[$ix]), enc($vend_row[$ix]), enc($vend_col[$ix])]); }
}
elsif ($job eq 'parse') {                   # lines 906-939 on dumps (one hex string per input line)
    expect(906, qr/^\s*\@chars = split\("",\$badge_dump\);/); expect(939, qr/\{"once"\} = sprintf/);
    my $parse = eval 'sub { my ($badge_dump) = @_; my $badge_info = {}; my (@chars, $msg, $i, $temp); no warnings;' . "\n"
                   . lines(906, 939) . ' return $badge_info; }';
    die "parse: $@" if $@;
    for my $h (input_lines()) {
        my $bi = $parse->(pack('H*', $h));
        print md5_hex(join('|', map { "$_=$bi->{$_}" } sort keys %$bi)), "\t$bi->{credits}\t$bi->{interaction_cnt}\t$bi->{spent}\t$bi->{id}\t$bi->{once}\n";
    }
}
elsif ($job eq 'strip30' || $job eq 'strip154') {     # lines 527-529 / 875-877 on replies (hex per line)
    my ($a, $b) = $job eq 'strip30' ? (527, 529) : (875, 877);
    expect($a, qr/^\s*\$badge_dump = \$rc;/);
    my $strip = eval 'sub { my ($rc) = @_; my $badge_dump = "";' . "\n" . lines($a, $b) . ' return $badge_dump; }'; die $@ if $@;
    for my $h (input_lines()) { print unpack('H*', $strip->(pack('H*', $h))), "\n"; }
}
elsif ($job eq 'gate') {                    # line 429: [cost, credits, row, col] -> first clause, whole condition
    my $src = cond(429);
    my ($first) = split(/ && /, $src);
    my $whole = eval "sub { no warnings; $src }"; die $@ if $@;
    my $cl1 = eval "sub { no warnings; $first }"; die $@ if $@;
    %vend_inputs = (k => 0); $keypad_buffer = 'k';
    for my $c (@{ inputs() }) {
        @vend_costs = (dec($c->[0])); $badge_info{credits} = dec($c->[1]); @vend_row = (dec($c->[2])); @vend_col = (dec($c->[3]));
        my $a = $cl1->() ? 1 : 0;
        @vend_costs = (dec($c->[0])); $badge_info{credits} = dec($c->[1]);
        print $a, ($whole->() ? 1 : 0), "\n";
    }
}
elsif ($job eq 'gate_items') {              # line 429 with the published tables: every code x every credits value given
    tables();
    my $whole = eval "sub { no warnings; " . cond(429) . " }"; die $@ if $@;
    my $in = inputs();
    for my $code (@{ $in->{codes} }) {
        $keypad_buffer = $code; my $bits = '';
        for my $c ($in->{lo} .. $in->{hi}) { $badge_info{credits} = $c; $bits .= $whole->() ? '1' : '0'; }
        print "$code\t", md5_hex($bits), "\t", ($bits =~ tr/1//), "\t", index($bits, '1'), "\n";
    }
}
elsif ($job eq 'post') {                    # line 573: [old credits, cost, new credits] -> true/false
    my $post = eval "sub { no warnings; " . cond(573) . " }"; die $@ if $@;
    %vend_inputs = (k => 0); $keypad_buffer = 'k';
    for my $c (@{ inputs() }) {
        $temp = dec($c->[0]); @vend_costs = (dec($c->[1])); $badge_info{credits} = dec($c->[2]);
        print $post->() ? 1 : 0, "\n";
    }
}
elsif ($job eq 'once') {                    # line 563: every pair of not-once bytes against each once given
    my $c = cond(563);
    my $f = eval "sub { no warnings; $c }"; die $@ if $@;
    for my $once (@{ inputs() }) {
        $badge_info{once} = $once; my $bits = '';
        for my $a (0 .. 255) { for my $b (0 .. 255) { $temp = [0, 0, 0, 0, 0, 0, 0, $a, $b, 0]; $bits .= $f->() ? '1' : '0'; } }
        print "$once\t$bits\n";
    }
}
elsif ($job eq 'credits_grid') {            # line 935 over seen 0..768 x spent 0000..FFFF: one digest per seen count
    expect(935, qr/\{"credits"\} = \(?\$\{\$badge_info\}\{"interaction_cnt"\} - hex\(\$\{\$badge_info\}\{"spent"\}\)/);
    my $f = eval 'sub { my $badge_info = $_[0]; ' . lines(935) . ' }'; die $@ if $@;
    my @spent = map { sprintf("%04X", $_) } 0 .. 65535;
    my $h = {};
    for my $c (@{ inputs() }) {
        my ($min, $max, $sum) = (9**9**9, -9**9**9, 0); my $ctx = Digest::MD5->new;
        for my $s (@spent) { $h->{interaction_cnt} = $c; $h->{spent} = $s; $f->($h); my $v = $h->{credits}; $ctx->add("$v,"); $min = $v if $v < $min; $max = $v if $v > $max; $sum += $v; }
        print "$c\t", $ctx->hexdigest, "\t$min\t$max\t$sum\n";
    }
}
elsif ($job eq 'hex') {                     # perl's hex() on strings (hex-encoded, or null for undef)
    for my $h (@{ inputs() }) { no warnings; my $s = defined $h ? pack('H*', $h) : undef; my $copy = defined $s ? substr($s . "x", 0, length($s)) : undef; out(enc(hex($copy))); }
}
elsif ($job eq 'checksum') {                # line 448 on sums
    expect(448, qr/^\s*\$checksum = chr\(\(256 - \$checksum & 0xFF\) & 0xFF\);/);
    my $f = eval "sub { no warnings; " . lines(448) . " 1 }"; die $@ if $@;
    for my $d (@{ inputs() }) { $checksum = dec($d); $f->(); out([length($checksum), ord($checksum)]); }
}
elsif ($job eq 'cipher') {                  # crypt() 1352-1451 and decrypt() 1215-1349: [id hex text, key text or null, data hex]
    expect(1215, qr/^sub decrypt\{/); expect(1349, qr/^\} # end sub decrypt\(\)/);
    expect(1352, qr/^sub crypt\{/);   expect(1451, qr/^\} # end sub crypt\(\)/);
    eval lines(1215, 1349); die $@ if $@;
    eval lines(1352, 1451); die $@ if $@;
    for my $c (@{ inputs() }) {
        my ($idhex, $key, $data) = @$c;
        my @k; $k[hex($idhex)] = $key if defined $key;
        my @p = split('', pack('H*', $data));
        my $buf = ''; my ($e, $d);
        { local *STDOUT; open(STDOUT, '>', \$buf) or die; $e = &crypt($idhex, \@p, \@k); $d = decrypt($idhex, \@p, \@k); close(STDOUT); }
        out([ref($e) ? unpack('H*', join('', @$e)) : $e, ref($d) ? join(',', @$d) : $d, $buf]);
    }
}
elsif ($job eq 'keys') {                    # lines 204-212 on a key file: the resulting @keys and perl's warnings
    expect(204, qr/^foreach \$line\(<IN>\)\{/); expect(212, qr/^\}/);
    for my $file (@{ inputs() }) {
        @keys = (); @warn = ();
        my $ok = eval { open(IN, "<", $file) or die "open"; eval lines(204, 212); die $@ if $@; close(IN); 1 };
        out({ ok => $ok ? 1 : 0, died => ($ok ? '' : "$@"), keys => [map { defined $_ ? unpack('H*', $_) : undef } @keys], warnings => [@warn] });
    }
}
elsif ($job eq 'sql') {                     # every SQL statement the server builds, from a parsed dump
    my $parse = eval 'sub { my ($badge_dump) = @_; my $badge_info = {}; my (@chars, $msg, $i, $temp); no warnings;' . "\n"
                   . lines(906, 939) . ' return $badge_info; }'; die $@ if $@;
    tables();
    my %stmt = (1079 => [1079, 1079], 1091 => [1091, 1092], 1096 => [1096, 1101], 1154 => [1154, 1154], 1165 => [1165, 1165], 1169 => [1169, 1169]);
    my %f; for my $k (keys %stmt) { $f{$k} = eval 'sub { my $badge_info = $_[0]; my $sql; ' . lines(@{ $stmt{$k} }) . ' return $sql; }'; die "$k: $@" if $@; }
    my %g; for my $k (373, 385, 397, 409, 421, 577) { $g{$k} = eval 'sub { my $sql; ' . lines($k) . ' return $sql; }'; die "$k: $@" if $@; }
    for my $c (@{ inputs() }) {
        my $bi = $parse->(pack('H*', $c->{dump}));
        $bi->{credits} = dec($c->{credits}) if $c->{credits};
        %badge_info = %$bi; $keypad_buffer = $c->{code};
        my %o = map { $_ => unpack('H*', $f{$_}->($bi)) } keys %f;
        $o{$_} = unpack('H*', $g{$_}->()) for keys %g;
        out(\%o);
    }
}
elsif ($job eq 'display') {                 # update_display() 1567-1821 stepped through scenarios
    expect(1567, qr/^sub update_display\{/); expect(1821, qr/^\} # end sub update_display\(\)/);
    our ($NOW, @SENT, $REPLY);
    { no warnings 'redefine'; no warnings 'once'; require Time::HiRes; *Time::HiRes::time = sub () { return $main::NOW; }; }
    eval 'sub send_packet { push @main::SENT, $_[1]; return $main::REPLY; }'; die $@ if $@;
    eval lines(1567, 1821); die $@ if $@;
    for my $c (@{ inputs() }) {
        my %d = (clear => 0, string => pack('H*', $c->{string}), time => 0, delay => 0.25, count => 0, last => "", dp1 => 0, dp2 => 0, dp3 => 0, dp4 => 0,
                 change => 0, another => 0, countdown => 1, now => 0, %{ $c->{set} || {} });
        $NOW = 1000; $REPLY = defined $c->{reply} ? pack('H*', $c->{reply}) : "Done\r\n";
        my @rows; my $buf = '';
        { local *STDOUT; open(STDOUT, '>', \$buf) or die;
          for my $step (@{ $c->{steps} }) {
              $NOW += $step->{ms} / 1000; $d{$_} = $step->{set}{$_} for keys %{ $step->{set} || {} };
              @SENT = (); update_display("port", \%d);
              push @rows, [join(',', map { unpack('H*', $_) } @SENT), $d{count}, $d{countdown}, $d{clear}, $d{now}, unpack('H*', $d{last})];
          }
          close(STDOUT); }
        out({ rows => \@rows, out => $buf });
    }
}
elsif ($job eq 'keypad' || $job eq 'status') {     # get_keypad() 1469-1529 / check_status() 1532-1555 on controller replies
    our $REPLY;
    eval 'sub send_packet { return $main::REPLY; }'; die $@ if $@;
    if ($job eq 'keypad') { expect(1469, qr/^sub get_keypad\{/); eval lines(1469, 1529); } else { expect(1532, qr/^sub check_status\{/); eval lines(1532, 1555); }
    die $@ if $@;
    for my $h (@{ inputs() }) {
        $REPLY = pack('H*', $h); my $buf = ''; my $r;
        { local *STDOUT; open(STDOUT, '>', \$buf) or die; no strict 'refs'; $r = $job eq 'keypad' ? &{"get_keypad"}("port") : &{"check_status"}("port"); close(STDOUT); }
        out([$r, $buf]);
    }
}
elsif ($job eq 'pick') {                    # pick_random_string() 1558-1564 and the phrase tables 19-33, under srand
    expect(1558, qr/^sub pick_random_string\{/);
    (my $t = lines(19, 33)) =~ s/^my /our /mg; eval $t; die $@ if $@;
    eval lines(1558, 1564); die $@ if $@;
    my $in = inputs();
    no strict 'refs';
    out({ map { $_ => [@{"main::$_"}] } @{ $in->{tables} } });
    for my $seed (@{ $in->{seeds} }) {
        srand($seed);
        out([map { my $name = $_; $name eq 'rand255' ? int(rand(255)) : $name eq 'rand150' ? int(rand(150)) : pick_random_string(\@{"main::$name"}) } @{ $in->{draws} }]);
    }
}
elsif ($job eq 'rand') {                    # perl's own rand: int(rand(n)) sequences after srand(seed)
    my $in = inputs();
    for my $seed (@{ $in->{seeds} }) { srand($seed); out([map { int(rand($_)) } @{ $in->{ns} }]); }
    srand($in->{seeds}[0]); out([map { sprintf('%.17g', rand()) } 1 .. 50]);
}
elsif ($job eq 'perlsem') {                 # the perl built-ins the server leans on, on odd inputs
    my $in = inputs();
    no warnings;
    for my $c (@{ $in->{substr} }) { my $s = dec($c->[0]); out(enc(defined $c->[2] ? substr($s, $c->[1], $c->[2]) : substr($s, $c->[1]))); }
    for my $c (@{ $in->{sprintf} }) { my $v = dec($c->[1]); my $r = eval { sprintf($c->[0], $v) }; out(defined $r ? $r : "died"); }
    for my $d (@{ $in->{chr} }) { my $v = dec($d); my $r = chr($v); out([length($r), ord($r)]); }
    for my $d (@{ $in->{ord} }) { out(ord(dec($d))); }
    for my $d (@{ $in->{str} }) { my $v = dec($d); out("" . (defined $v ? $v : "")); }
    for my $d (@{ $in->{int} }) { my $v = dec($d); out(enc(int($v))); }
    for my $c (@{ $in->{split} }) { out([map { unpack('H*', $_) } split($c->[0], pack('H*', $c->[1]))]); }
    out([map { unpack("b*", chr($_)) } 0 .. 255]);
    out([map { unpack("H*", chr($_)) } 0 .. 255]);
    out([map { unpack('H*', uc(chr($_))) } 0 .. 255]);
    for my $c (@{ $in->{binop} }) {
        my ($a, $b) = (dec($c->[1]), dec($c->[2]));
        my $r = $c->[0] eq '&' ? ($a & $b) : $c->[0] eq '>>' ? ($a >> $b) : $c->[0] eq '-' ? ($a - $b) : die;
        out(enc($r));
    }
}
else { die "unknown job $job\n"; }
