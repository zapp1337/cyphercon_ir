# main.py - launcher for the Cyphercon 9 badge.  FLAMINGO-LAUNCHER (install.sh looks for this word)
#
# Hold switch 1 pushed in while the badge powers up (or resets): the flamingo tool starts.
# Otherwise the badge's own pager firmware runs, from stock_main.py: your backup of the stock main.py,
# renamed (install.sh does the backup and the rename). If stock_main.py is missing the flamingo tool starts.
#
# Nothing here touches the IR pins.

import gc
import machine
import time


def _switch1_pushed():
    p = machine.Pin(14, machine.Pin.IN, machine.Pin.PULL_UP)       # switch 1 push, active low
    time.sleep_ms(30)
    low = 0
    for _ in range(8):
        if p.value() == 0:
            low += 1
        time.sleep_ms(5)
    return low >= 7


def _have(name):
    try:
        open(name).close()
        return True
    except OSError:
        return False


gc.collect()
if _switch1_pushed() or not _have("stock_main.py"):
    import cyphercon53  # noqa: F401  (the largest file first, while memory is at its emptiest)
    gc.collect()
    import flamingo
    flamingo.main()
else:
    import stock_main  # noqa: F401  (the stock firmware runs its own loop when imported)
