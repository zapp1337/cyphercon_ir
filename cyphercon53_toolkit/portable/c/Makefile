# Cyphercon 5.3 protocol core, C99.  Run from this directory (or: make -C portable/c <target>).
#
#   make            the library: build/libcyphercon53.a and build/libcyphercon53.<so>
#   make test       ../../tests/test_c_core.py against a strict-flags build (vectors + differential tests)
#   make sanitize   the same tests, and the example, against a build with -fsanitize=address,undefined
#   make example    build and run examples/loopback.c (the core talking to itself; prints "loopback: ok")
#   make targets    compile-only check for other machines: 16-bit int, big-endian, 32-bit MCUs
#   make mutants    break the core in known ways and check that the tests notice each one (slow)
#   make clean
#
# Nothing here talks to hardware, opens a serial port or installs anything. Needs clang and python3
# (the sanitize target also needs python3-config, to link a sanitizer-enabled interpreter host).

CC      = clang
PYTHON  = python3
AR      = ar
STRICT  = -std=c99 -Wall -Wextra -Wpedantic -Werror
CFLAGS  = $(STRICT) -Wconversion -Wshadow -O2
SANFLAGS = $(STRICT) -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all

B       = build
TESTS   = ../../tests
SO      = $(if $(filter Darwin,$(shell uname -s)),dylib,so)
PYEMBED = $(shell $(PYTHON)-config --embed --ldflags)
RESDIR  = $(shell $(CC) -print-resource-dir)

LIB      = $(B)/libcyphercon53.$(SO)
TESTLIB  = $(B)/libcyphercon53_test.$(SO)
SANLIB   = $(B)/libcyphercon53_san.$(SO)
PYHOST   = $(B)/pyhost_san

# No C library for these is installed here, so "targets" runs the compiler front end only (-fsyntax-only), with
# the five <string.h> functions declared by a stub header: it checks types, widths and warnings, not behaviour.
OTHER_TARGETS = msp430-elf powerpc-unknown-linux-gnu mips-unknown-linux-gnu armv7m-none-eabi riscv32-unknown-elf xtensa-esp32-elf
FREESTANDING  = -ffreestanding -nostdinc -isystem $(RESDIR)/include -isystem $(TESTS)/c_core_freestanding

.PHONY: all lib test sanitize example targets mutants clean $(OTHER_TARGETS)

all: lib

lib: $(B)/libcyphercon53.a $(LIB)

$(B):
	mkdir -p $(B)

$(B)/cyphercon53.o: cyphercon53.c cyphercon53.h | $(B)
	$(CC) $(CFLAGS) -c -o $@ cyphercon53.c

$(B)/libcyphercon53.a: $(B)/cyphercon53.o
	$(AR) rcs $@ $<

$(LIB): cyphercon53.c cyphercon53.h | $(B)
	$(CC) $(CFLAGS) -fPIC -shared -o $@ cyphercon53.c

# the core plus the struct-layout table the ctypes tests check themselves against
$(TESTLIB): cyphercon53.c cyphercon53.h $(TESTS)/c_core_layout.c | $(B)
	$(CC) $(CFLAGS) -fPIC -shared -I. -o $@ cyphercon53.c $(TESTS)/c_core_layout.c

$(SANLIB): cyphercon53.c cyphercon53.h $(TESTS)/c_core_layout.c | $(B)
	$(CC) $(SANFLAGS) -fPIC -shared -I. -o $@ cyphercon53.c $(TESTS)/c_core_layout.c

# a Python interpreter whose executable carries the sanitizer runtime, so it can load $(SANLIB)
$(PYHOST): $(TESTS)/c_core_pyhost.c | $(B)
	$(CC) -std=c99 -g -fsanitize=address,undefined -o $@ $(TESTS)/c_core_pyhost.c $(PYEMBED)

$(B)/loopback: examples/loopback.c cyphercon53.c cyphercon53.h | $(B)
	$(CC) $(CFLAGS) -o $@ examples/loopback.c cyphercon53.c

$(B)/loopback_san: examples/loopback.c cyphercon53.c cyphercon53.h | $(B)
	$(CC) $(SANFLAGS) -o $@ examples/loopback.c cyphercon53.c

test: $(TESTLIB)
	CC53_LIB=$(abspath $(TESTLIB)) $(PYTHON) $(TESTS)/test_c_core.py

sanitize: $(SANLIB) $(PYHOST) $(B)/loopback_san
	CC53_LIB=$(abspath $(SANLIB)) CC53_SANITIZE=1 CC53_PYHOST=$(abspath $(PYHOST)) PYTHONMALLOC=malloc \
	    $(PYHOST) $(TESTS)/test_c_core.py
	$(B)/loopback_san

example: $(B)/loopback
	$(B)/loopback

targets: $(OTHER_TARGETS)

$(OTHER_TARGETS):
	$(CC) -target $@ $(FREESTANDING) $(CFLAGS) -fsyntax-only cyphercon53.c

mutants: | $(B)
	$(PYTHON) $(TESTS)/c_core_mutants.py

clean:
	rm -rf $(B)
