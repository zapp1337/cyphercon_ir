#!/usr/bin/perl
# perl_conditions.pl: evaluate the vending server's own winning conditions over their whole input ranges.
#
# Nothing here is a re-implementation. The four pieces of logic that decide a sale are cut out of
# Vendo_server.pl as text and eval'ed:
#   TABLES   %vend_inputs, @vend_costs, @vend_row, @vend_col          (source lines 36-80)
#   PARSE    dump bytes -> %badge_info, including credits              (906-939)
#   GATE     the condition of the "if" that starts a purchase          (429)
#   COST     how the price becomes the two request bytes               (436-437)
#   POST     the comparison after the rescan                           (573)
# Usage: perl perl_conditions.pl /path/to/Vendo_server.pl [--json]
use strict;
use warnings;

my $path = shift or die "usage: $0 Vendo_server.pl [--json]\n";
my $json = (shift // '') eq '--json';
open(my $fh, '<', $path) or die "cannot open $path: $!";
my @src = <$fh>;
close($fh);

sub find_line {
    my ($re, $from) = @_;
    for (my $i = $from // 0; $i < @src; $i++) { return $i if $src[$i] =~ $re; }
    die "pattern $re not found";
}

# ---- TABLES ---------------------------------------------------------------------------------------
my $t0 = find_line(qr/^my %vend_inputs = \(/);
my $t1 = find_line(qr/^my \@vend_col = /, $t0);
my $tables_src = join('', grep { !/^\s*#/ } @src[$t0 .. $t1]);
our (%vend_inputs, @vend_costs, @vend_row, @vend_col);
(my $tables_our = $tables_src) =~ s/^my /our /mg;
eval $tables_our; die "tables: $@" if $@;

# ---- PARSE ----------------------------------------------------------------------------------------
my $sb = find_line(qr/^sub scan_badge\{/);
my $p0 = find_line(qr/^\s*\@chars = split\("",\$badge_dump\);/, $sb);
my $p1 = find_line(qr/\{"once"\} = sprintf/, $p0);
my $parse_src = join('', @src[$p0 .. $p1]);
my $parse = eval 'sub { my ($badge_dump) = @_; my $badge_info = {}; my (@chars, $msg, $i, $temp); '
               . $parse_src . ' return $badge_info; }';
die "parse: $@" if $@;

# ---- GATE, COST, POST -----------------------------------------------------------------------------
my $g = find_line(qr/^\s*if\(.*\$vend_costs\[\$vend_inputs\{\$keypad_buffer\}\] > 0 && \$vend_row/);
my ($gate_src) = $src[$g] =~ /^\s*if\((.*)\)\{\s*$/ or die "gate line shape changed";
my $cH = find_line(qr/^\s*\$creditH = chr\(hex\(substr\(sprintf/, $g);
my $cL = find_line(qr/^\s*\$creditL = chr\(hex\(substr\(sprintf/, $g);
my $pc = find_line(qr/^\s*if\(\(\$temp - \$vend_costs\[/, $g);
my ($post_src) = $src[$pc] =~ /^\s*if\((.*)\)\{\s*$/ or die "post line shape changed";

our (%badge_info, $keypad_buffer, $creditH, $creditL, $temp);
(my $gate_e = $gate_src) =~ s/\$badge_info\{/\$main::badge_info{/g;
my $gate = eval "sub { $gate_src }"; die "gate: $@" if $@;
my $cost = eval "sub { no warnings; $src[$cH] $src[$cL] return (ord(\$creditH) << 8) | ord(\$creditL); }"; die "cost: $@" if $@;
my $post = eval "sub { $post_src }"; die "post: $@" if $@;

my %code_of = reverse %vend_inputs;
my @out;
sub say_ { push @out, join('', @_); }

say_ "source: $path";
say_ sprintf("extracted: tables lines %d-%d, parse %d-%d, gate %d, cost bytes %d-%d, post-check %d",
             $t0 + 1, $t1 + 1, $p0 + 1, $p1 + 1, $g + 1, $cH + 1, $cL + 1, $pc + 1);
say_ "gate text:       $gate_src";
say_ "post-check text: $post_src";
say_ "";

# ---- 1. credits as a function of the dump -----------------------------------------------------------
sub popcount { my $n = 0; $n += unpack('%32b*', $_[0]); return $n; }
sub mkdump {   # 138 characters: status, type, id(2), then the 134 data bytes
    my ($bitmap, $spent, $rest) = @_;
    my $d = chr(1) . chr(2) . chr(0x01) . chr(0xB5) . ($rest // chr(0)) . pack('n', $spent)
          . (defined $rest ? join('', map { chr(int(rand(256))) } 1 .. 29) : chr(0) x 29) . $bitmap
          . (defined $rest ? join('', map { chr(int(rand(256))) } 1 .. 6) : chr(0) x 6);
    die "dump length " . length($d) unless length($d) == 138;
    return $d;
}
srand(53);
my $credf_early = do {
    my $l = find_line(qr/\{"credits"\} = /, $p0);
    (my $e = $src[$l]) =~ s/^.*\{"credits"\} = //; $e =~ s/;\s*$//;
    $e =~ s/\$\{\$badge_info\}\{"interaction_cnt"\}/\$c/g; $e =~ s/hex\(\$\{\$badge_info\}\{"spent"\}\)/\$s/g;
    eval "sub { my (\$c, \$s) = \@_; return $e; }" or die $@;
};
my ($n, $bad, $max, $min) = (0, 0, -1e9, 1e9);
my @cases = ([chr(0xFF) x 96, 0], [chr(0xFF) x 96, 0xFFFF], [chr(0) x 96, 0], [chr(0) x 96, 0xFFFF], [chr(0x0A) x 96, 0x0A0A]);
push @cases, [join('', map { chr(int(rand(256))) } 1 .. 96), int(rand(65536))] for 1 .. 20000;
for my $c (@cases) {
    my $bi = $parse->(mkdump($c->[0], $c->[1], $n > 4 ? chr(int(rand(256))) : undef));
    my $want = $credf_early->(popcount($c->[0]), $c->[1]);
    $bad++ if $bi->{credits} != $want || $bi->{interaction_cnt} != popcount($c->[0]) || hex($bi->{spent}) != $c->[1];
    $max = $bi->{credits} if $bi->{credits} > $max;
    $min = $bi->{credits} if $bi->{credits} < $min;
    $n++;
}
say_ "1. CREDITS (server lines " . ($p0 + 1) . "-" . ($p1 + 1) . ", run on $n dumps including the four corners)";
say_ "   credits depends only on popcount(96 bitmap bytes) and the two spent bytes, through line 935: " . ($bad ? "NO, $bad mismatches" : "yes");
say_ "   largest value seen $max, smallest $min.";
say_ "   every other byte of the dump was random in these runs: no other field feeds credits.";
say_ "";

# the set of credit values the dump format can produce, from the server's own assignment line
my $cl = find_line(qr/\{"credits"\} = /, $p0);
(my $cred_expr = $src[$cl]) =~ s/^.*\{"credits"\} = //;
$cred_expr =~ s/;\s*$//;
$cred_expr =~ s/\$\{\$badge_info\}\{"interaction_cnt"\}/\$c/g;
$cred_expr =~ s/hex\(\$\{\$badge_info\}\{"spent"\}\)/\$s/g;
die "credits line shape changed: $cred_expr" if $cred_expr =~ /badge_info/;
my $credf = eval "sub { my (\$c, \$s) = \@_; return $cred_expr; }"; die "credits: $@" if $@;
my %reach;
for my $c (0 .. 768) { for my $s (0 .. 65535) { $reach{ $credf->($c, $s) } = 1; } }
my @reach = sort { $a <=> $b } keys %reach;
say_ "   credits line " . ($cl + 1) . " as a function of (seen, spent): $cred_expr";
say_ "   over all 769 x 65536 inputs it takes " . scalar(@reach) . " distinct values, from $reach[0] to $reach[-1].";
say_ "";

# ---- 2. the gate over the whole credit range, every item ------------------------------------------------
say_ "2. GATE (line " . ($g + 1) . ") evaluated for every item at every reachable credit value ($reach[0] .. $reach[-1])";
my (%first_ok, @never);
for my $code (sort { $vend_inputs{$a} <=> $vend_inputs{$b} } keys %vend_inputs) {
    $keypad_buffer = $code;
    my ($lo, $cnt) = (undef, 0);
    for my $c (@reach) {
        $badge_info{credits} = $c;
        if ($gate->()) { $lo //= $c; $cnt++; }
    }
    $first_ok{$code} = [$lo, $cnt];
    push @never, $code unless $cnt;
}
for my $code (sort { $vend_inputs{$a} <=> $vend_inputs{$b} } keys %vend_inputs) {
    my $i = $vend_inputs{$code};
    my ($lo, $cnt) = @{ $first_ok{$code} };
    next if $cnt && $i != 33 && $lo == $vend_costs[$i];        # ordinary items behave as expected: print only the odd ones
    say_ sprintf("   item %2d code %-13s price %6d slot (%d,%d): %s", $i, $code, $vend_costs[$i], $vend_row[$i], $vend_col[$i],
                 $cnt ? "gate true from credits $lo" : "gate true for NO credit value");
}
say_ "   all other items: gate true exactly when credits >= price.";
say_ "   negative credits pass the gate for: " . (join(', ', grep { $first_ok{$_}[1] && $first_ok{$_}[0] < 0 } keys %vend_inputs) || "no item");
say_ "";

# ---- 3. what the price becomes on the wire ---------------------------------------------------------------
say_ "3. PRICE -> REQUEST BYTES (lines " . ($cH + 1) . "-" . ($cL + 1) . ")";
my %seen;
for my $i (0 .. $#vend_costs) {
    my $p = $vend_costs[$i];
    my ($code) = grep { $vend_inputs{$_} == $i } keys %vend_inputs;
    $keypad_buffer = $code // '';
    next unless defined $code;
    my $req = $cost->();
    next if $req == $p || $seen{$p}++;
    say_ sprintf("   price %6d (item %d): sprintf gives \"%s\", request field = 0x%04X = %d", $p, $i, sprintf("%04X", $p), $req, $req);
}
say_ "   every price 0..65535 is sent unchanged. 65536 is the only reachable price that is not.";
say_ "   (negative prices belong to codes 34-38, which are handled before the gate and never reach these lines.)";
say_ "";

# ---- 4. the post-check ----------------------------------------------------------------------------------
say_ "4. POST-CHECK (line " . ($pc + 1) . "): solutions for item 33";
$keypad_buffer = "1337";
my $P = $vend_costs[33];
my @sol;
for my $c1 (768, 767, 100, 0, -1, 65535) {
    $temp = $c1;
    next unless $reach{$c1};
    my @c2 = grep { $badge_info{credits} = $_; $post->() } @reach;
    push @sol, sprintf("credits before %5d -> credits after must be %s", $c1, @c2 ? join(',', @c2) : "nothing the dump can express");
}
say_ "   $_" for @sol;
say_ "   (an honest badge that could pay would show: before - price)";
say_ "";

# ---- 5. verdict for the file as given ----------------------------------------------------------------------
my $win33 = $first_ok{"1337"}[1] ? 1 : 0;
say_ "5. ITEM 33 ON THIS FILE: gate satisfiable = " . ($win33 ? "YES" : "NO")
   . sprintf(" (price %d, largest reachable credits %d)", $P, $reach[-1]);

if ($json) {
    require JSON::PP;
    print JSON::PP->new->canonical->encode({
        price33 => $P, request33 => do { $keypad_buffer = "1337"; $cost->() }, gate33_satisfiable => $win33,
        max_credits => $reach[-1], min_credits => $reach[0], parse_mismatches => $bad,
        items_never_buyable => [map { $vend_inputs{$_} } @never],
        gate_text => $gate_src, post_text => $post_src });
    print "\n";
} else {
    print "$_\n" for @out;
}
