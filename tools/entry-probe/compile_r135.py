"""Discard the signed formatter's temporary console before native launchd exec."""
from pathlib import Path

from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once

HERE = Path(__file__).resolve().parent
STAGE = 'r135-launch-stdio'


def launch_with_clean_stdio(source):
    launch = (HERE / 'IN2020LaunchStdio.h').read_text() + '\n' + source
    launch = launch.replace('SMLAUNCH134', 'SMLAUNCH135')
    return once(launch, '    task_t previous = current_task();',
                '''    error = in2020_launch_close_stdio(p);
    if (error) in2020_first_exec_stop(error);

    task_t previous = current_task();''')


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_with_clean_stdio), live_provider)
