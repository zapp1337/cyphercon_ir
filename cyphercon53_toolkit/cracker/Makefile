CC ?= cc
CFLAGS ?= -O3 -mcpu=native -Wall -Wextra -pthread
UNAME := $(shell uname -s)

all: oracle_scan $(if $(filter Darwin,$(UNAME)),gpu_scan)

# CPU scanner: portable C; uses NEON on arm64, plain C elsewhere (or with -DNO_NEON)
oracle_scan: oracle_scan.c speck40.h
	$(CC) $(CFLAGS) -o $@ oracle_scan.c

# GPU scanner: macOS + Metal only; shader is compiled at run time, no Xcode needed
gpu_scan: gpu_scan.m speck40.h
	clang -O2 -fobjc-arc -framework Metal -framework Foundation -o $@ gpu_scan.m

clean:
	rm -f oracle_scan gpu_scan
.PHONY: all clean
