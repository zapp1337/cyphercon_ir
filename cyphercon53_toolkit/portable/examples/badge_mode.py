# Be a badge. Replace the transport line with the one for your board (see transports/).
import cyphercon53 as cc
from transports.hackir_serial import HackIR

MY_ID = 0x01B5
MY_KEY = bytes([0xbc, 0xef, 0x2d, 0xd2, 0x67, 0x56, 0x29, 0x18, 0x29, 0x2c])   # this id's entry in the 2022 key file

badge = cc.Badge(MY_ID, MY_KEY)
ir = HackIR("/dev/ttyUSB0")
ir.write(badge.button())            # wake up and say hello
cc.serve(badge, ir)                 # answer pings, dump requests and spend requests until interrupted
