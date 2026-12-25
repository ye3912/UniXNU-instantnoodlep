"""Release original launchd and the live factory AppleKeyStore after RAM Data restore."""
from pathlib import Path

from compile_r129 import once
from compile_r133 import build_restore, sha

HERE = Path(__file__).resolve().parent
STAGE = 'r134-keybagd'
ABI = {
    'kebab_aks_userclient_impl.h': '0279e5c4fb923d20319cbf2fc1a7bb38458e97cdfcd2e72e0592dd485e0d02a9',
    'kebab_aks_cookie_impl.h': '431931da7f669810bad06dcbd017272a70873af3a0f9171d8fe6be809c66c998',
}


def finish_stage(source, launch_transform=None):
    marker = 'void\nin2020_formatter_exit(proc_t p, int status)'
    launch = (HERE / 'IN2020LaunchAfterRestore.h').read_text()
    if launch_transform is not None:
        launch = launch_transform(launch)
    source = once(source, marker, launch + '\n' + marker)
    return once(source, '    in2020_first_exec_stop(error);\n}',
                '''    if (error) {
        in2020_first_exec_stop(error);
    }
    in2020_launch_after_restore(p);
}''')


def live_provider(source, directory):
    headers = {}
    for name, expected in ABI.items():
        raw = (directory / name).read_bytes()
        if sha(raw) != expected:
            raise ValueError(f'Unexpected AppleKeyStore source: {name}')
        headers[name] = raw.decode()
    native = headers['kebab_aks_userclient_impl.h']
    native = once(native, '#include "kebab_aks_cookie_impl.h"', headers['kebab_aks_cookie_impl.h'])
    native = once(native, 'HiOSHardwareRootFactoryCD', 'IN2020VolatileFactoryCD')
    native = once(native, 'authenticated durable hardware bag available', 'authenticated volatile bank available')
    native = once(native, 'persisted C/D policy', 'volatile C/D policy')
    native = once(native, 'result=%x; hardware factory bag;', 'result=%x; volatile factory bank;')
    native = once(native, ' IOLog("KEBAB AKS ACCESS:',
                  ' IOLog("SMAKS134 CALL pid=%d selector=%u status=0x%x\\n", proc_selfpid(), selector, result);\n'
                  ' IOLog("KEBAB AKS ACCESS:')
    return once(source, '#include "kebab_aks_userclient_impl.h"', native)


if __name__ == '__main__':
    build_restore(STAGE, finish_stage, live_provider)
