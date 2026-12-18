# Be an "evil badge" in a vending socket: not a badge, reports whatever suits it, handshake still valid.
import cyphercon53 as cc
from transports.hackir_serial import HackIR

MY_ID = 0x01B5
MY_KEY = bytes([0xbc, 0xef, 0x2d, 0xd2, 0x67, 0x56, 0x29, 0x18, 0x29, 0x2c])

evil = cc.EvilBadge(MY_ID, MY_KEY, plan=0)      # 0 plain, 1 red-65536, 2 wrap: see RED_BADGE.md section 7
cc.serve(evil, HackIR("/dev/ttyUSB0"))
