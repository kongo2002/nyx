"""Watched dummy service: service.py <name>"""

import os
import signal
import sys
import time


def slow_exit(_signum, _frame):
    time.sleep(0.7)
    os._exit(0)


name = sys.argv[1]

if name == "slow":
    signal.signal(signal.SIGTERM, slow_exit)
elif name == "stubborn":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

while True:
    signal.pause()
