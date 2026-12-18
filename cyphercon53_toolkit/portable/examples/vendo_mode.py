# Be the vending machine: scan the badge in front of you and sell it something.
import cyphercon53 as cc
from transports.hackir_serial import HackIR

keys = cc.load_keys(open("Tymkrs_Cyphercon_2020_keys.txt").read())
vendo = cc.Vendo(HackIR("/dev/ttyUSB0"), keys, on_dispense=lambda row, col: print("DISPENSE row", row, "col", col))

badge = vendo.scan()
if badge is None:
    print("no badge answered")
else:
    print("badge 0x%04x: %d seen, %d spent, %d credits" % (badge["id"], badge["seen"], badge["spent"], badge["credits"]))
    print(vendo.buy("42"))          # keypad code without the enter key; "1337" is the Red Badge

# Rules other than the 2022 server's are one argument each:
#   cc.Vendo(ir, keys, gate=False)                      no balance check before asking (the design notes)
#   cc.Vendo(ir, keys, gate=False, rescan="spent")      ... and verify that spent rose by the amount asked
#   cc.Vendo(ir, keys, credits_bits=16)                 16-bit balance
