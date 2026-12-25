"""Package an additional unchanged 20H392 IOWatchdog module."""
from compile_r136 import STAGE, WATCHDOG
from package_r132 import package

WATCHDOG_SHA = '9bebb0c0f90d50c7703c99db551ac0894ddcda8eab83d8ded5fdf11bd3b13efb'

if __name__ == '__main__':
    package(STAGE, 'r135-launch-stdio', 'r135-launch-stdio',
            (b'SMWATCH136 PREPARE', b'SMLAUNCH136 HANDOFF', b'SMAKS134 CALL'), __file__,
            {WATCHDOG: WATCHDOG_SHA})
