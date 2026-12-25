"""Boot 20H392 with enough RAM Data capacity for original migration."""
from functools import partial
import sys

from audit_r130_handoff import audit
from build_r183_data import DATA_BYTES, package_transport, qualify
import desktop_screen_r181 as screen
from finalize_r152 import finalize
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE


STAGE = 'r183-migration-data'
PARENT = 'r182-vnode-budget'
DATE = '2026-11-27'
PREVIOUS_TAG = 'r181'
MARKERS = tuple(marker.replace(b'r181\0', b'r183\0').replace(b'SMUI181', b'SMUI183')
                for marker in screen.MARKERS)


def efi(stage=STAGE):
    audit(stage, {STORAGE_PROPERTY: STORAGE_VALUE.hex(), VNODE_PROPERTY: VNODE_VALUE.hex()},
          (CHOSEN_PROPERTY, CHOSEN_VALUE), seed_module='build_r183_data')


def verify():
    screen.base.watchdog.verify(
        stage=STAGE, parent_stage=PARENT, markers=MARKERS, additional_verify=screen.verify,
        parent_build_tag=PREVIOUS_TAG, expected_data=qualify())


if __name__ == '__main__':
    actions = {
        'qualify': lambda: print(qualify()),
        'build': partial(
            screen.base.build_restore, STAGE, partial(screen.configure, stage=STAGE),
            screen.parent.launch_source, screen.base.cga.exit_source,
            restore_transform=screen.base.repair.restore_source,
            provider_transform=screen.base.quiet.provider_source,
            data_bytes=DATA_BYTES, qualify_data=qualify),
        'package': partial(
            screen.base.build_image, STAGE, PARENT, screen.STAGE, MARKERS, __file__,
            additional_executables=screen.fairplay.EXECUTABLES, expected_executables=17,
            output_date=DATE, parent_build_tag=PREVIOUS_TAG,
            data_transport=package_transport),
        'efi': efi,
        'verify': verify,
        'finish': partial(finalize, STAGE, screen.parent.STAGE, (screen.STAGE, PARENT, STAGE), output_date=DATE),
    }
    action, = sys.argv[1:]
    actions[action]()
