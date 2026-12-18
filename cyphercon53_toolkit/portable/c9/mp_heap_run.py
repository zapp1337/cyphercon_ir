# mp_heap_run.py - run the flamingo tool under unix MicroPython with a Pico-sized heap and report memory.
#
#     python3 tools/pack_keys.py /tmp/c9run/keys.bin
#     micropython -X heapsize=160k mp_heap_run.py /tmp/c9run
#
# The folder argument plays the badge's flash: it must hold keys.bin; flamingo_pairs.txt is written there.
# The app, cyphercon53.py and c9drv.py are the files that go on the badge, unchanged; only the hardware is
# c9fake.FakeHW. The peer is cyphercon53.Badge (the firmware model in proto/ needs CPython).
#
# This file imports cyphercon53.py first and alone, as main.py does on the badge (it is the largest file to
# compile), and then hands over to mp_heap_steps.py, which imports the app and runs every screen.
#
# Each line: screen, gc.mem_alloc() in bytes during that screen's run, and the check made on the peer:
#     raw   the highest value seen, sampled at every sleep, uncollected garbage included (so it creeps up
#           towards the heap size during long waits and says little by itself);
#     live  the high-water mark of memory really in use: every 8th sample is taken after a gc.collect();
#     end   in use when the screen's run is over.
# The figures include the test scaffolding (mp_heap_steps.py, the fake hardware, the peer), and unix
# MicroPython is a 64-bit build whose objects are about twice the size of the RP2040's, so they are an upper
# bound for the badge.
# Also runs on CPython (no memory figures) as a quick check of the scripts themselves.

import gc
import sys

_here = __file__.rsplit("/", 1)[0] if "/" in __file__ else "."
sys.path.append(_here)
sys.path.append(_here + "/..")
_mem = gc.mem_alloc if hasattr(gc, "mem_alloc") else (lambda: 0)

gc.collect()
m0 = _mem()
import cyphercon53  # noqa: E402,F401
gc.collect()
m1 = _mem()
import mp_heap_steps  # noqa: E402

mp_heap_steps.run(sys.argv[1], _here, m0, m1)
