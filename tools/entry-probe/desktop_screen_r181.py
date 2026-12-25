"""Export real IN2020 panel snapshots via UniXNU's existing GSC1 decoder."""
from functools import partial
from hashlib import sha256
from pathlib import Path
import sys

from compile_r134 import once
import desktop_r180 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r181-desktop-screen'
base = parent.base
fairplay = parent.fairplay
MARKERS = tuple(marker.replace(b'r180\0', b'r181\0').replace(b'SMUI180', b'SMUI181')
                for marker in parent.MARKERS) + (b'screen.snapshot\0', b'IN2020 SCREEN result=')


def cdc_source(source):
    worker = 'static void\nfastboot_cdc_worker('
    source = once(source, worker, (HERE / 'IN2020ScreenCdc.inc').read_text() + '\n' + worker)
    reset = '            } else if (!invalid && ready && !strcmp(line, "reboot.fastboot")) {'
    return once(source, reset, '''            } else if (!invalid && !strcmp(line, "screen.snapshot")) {
                in2020_screen_snapshot(generation);
''' + reset)


def configure(scope, *, stage=STAGE):
    parent.configure(scope, stage=stage, adapter_transform=cdc_source)
    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop(source) + '\n' + panel


def verify(active, work, native, kernel):
    from verify_r133 import BASE, V, P

    parent.verify(active, work, native, kernel)
    raw = native.read_bytes()
    for caller, targets in {
        '_fastboot_cdc_worker': ('_in2020_screen_snapshot',),
        '_in2020_screen_snapshot': ('_in2020_panel_snapshot', '_in2020_nonce_cdc_send', '_crc32'),
    }.items():
        sites = V['branch_sites'](native, caller, include_tail=True)
        for target in targets:
            assert all(BASE['at'](raw, addr, 4) == BASE['at'](kernel, addr, 4) for addr in sites[target])
    P['write_json'](active / 'desktop-screen.json', dict(kernel_sha256=sha256(kernel).hexdigest(),
        wire='GSC1', width=216, height=475, pixel='RGB565', maximum_payload_bytes=512,
        stable_double_read=True, runtime_qualified=False))


if __name__ == '__main__':
    from finalize_r152 import finalize

    steps = dict(
        build=partial(base.build_restore, STAGE, configure, parent.launch_source, base.cga.exit_source,
                      restore_transform=base.repair.restore_source, provider_transform=base.quiet.provider_source),
        package=partial(base.build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(fairplay.parent.migration.efi, STAGE),
        verify=partial(base.watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, parent.reboot.STAGE, (parent.parent.STAGE, parent.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
