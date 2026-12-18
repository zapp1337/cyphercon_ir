# Host build of the flamingo app (the Tengucon badge program) for a computer. Run from this directory
# (or: make -C portable/tengu/host <target>).
#
#   make            build/flamingo_host: the app sources unchanged, on badge_host.c instead of a badge
#   make sanitize   build/flamingo_host_san: the same with -fsanitize=address,undefined
#   make gate       build/gate_check: the app's transmit gate called directly (gate_check.c)
#   make test       ../../../tests/test_tengu_app.py (builds both, runs the app against the firmware model
#                   and the 2022 Perl server)
#   make clean
#
# Needs clang and python3. Nothing here talks to hardware, opens a serial port or installs anything.

CC      = clang
PYTHON  = python3
STRICT  = -std=c99 -Wall -Wextra -Wpedantic -Werror
CFLAGS  = $(STRICT) -Wshadow -Wconversion -Wno-sign-conversion -O2 -D_POSIX_C_SOURCE=200809L
SANFLAGS = $(STRICT) -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all \
           -D_POSIX_C_SOURCE=200809L

B    = build
APP  = ../app/flamingo/main
CORE = ../../c
# fl_libc.c (memmove, memcmp for the badge) is left out: the computer has a C library.
SRCS = $(APP)/flamingo.c $(APP)/fl_screens.c $(APP)/fl_ui.c $(APP)/fl_link.c $(APP)/fl_text.c \
       $(CORE)/cyphercon53.c $(B)/keys_table.c badge_host.c
HDRS = $(APP)/fl.h $(APP)/fl_keys.h $(CORE)/cyphercon53.h badge.h ../badge_ir.h
INC  = -I. -I.. -I$(APP) -I$(CORE)

.PHONY: all sanitize gate test clean

all: $(B)/flamingo_host

$(B):
	mkdir -p $(B)

# the key table, from the public 2022 key file (same default path as hw/badgectl.py)
$(B)/keys_table.c: ../tools/gen_keys.py | $(B)
	$(PYTHON) ../tools/gen_keys.py $@

$(B)/flamingo_host: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(INC) -o $@ $(SRCS)

$(B)/flamingo_host_san: $(SRCS) $(HDRS)
	$(CC) $(SANFLAGS) $(INC) -o $@ $(SRCS)

sanitize: $(B)/flamingo_host_san

# the transmit gate on its own: gate_check.c instead of the app's screens
GATE_SRCS = gate_check.c $(APP)/fl_link.c $(APP)/fl_text.c $(CORE)/cyphercon53.c $(B)/keys_table.c badge_host.c

$(B)/gate_check: $(GATE_SRCS) $(HDRS)
	$(CC) $(SANFLAGS) $(INC) -o $@ $(GATE_SRCS)

gate: $(B)/gate_check

test: all sanitize gate
	$(PYTHON) ../../../tests/test_tengu_app.py

clean:
	rm -rf $(B)
