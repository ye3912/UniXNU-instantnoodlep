"""Apply GF's iOS 16 display-scale declaration to the existing r150 image."""
from hashlib import sha256
from pathlib import Path
import runpy

from package_r132 import package
from package_r146 import CODEC_SHA, REFERENCE

STAGE = 'r151-display-scale'
PARENT = 'r150-sandbox-container'
GF_SCRIPT = REFERENCE / 'adt-display-scale.py'
GF_SHA = '1b0baa4f871ae20d9d23416acb3e89cb6848a4b9ddf27f9fd5a03d831e37138a'
PROPERTY, VALUE = 'display-scale', '03000000'


def display_scale(data):
    assert sha256(GF_SCRIPT.read_bytes()).hexdigest() == GF_SHA
    assert sha256((REFERENCE / 'adt-codec.py').read_bytes()).hexdigest() == CODEC_SHA
    transform = runpy.run_path(str(GF_SCRIPT))
    assert transform['PROPERTY'] == PROPERTY and transform['VALUE'].hex() == VALUE
    updated = transform['change'](data)
    assert updated != data, 'Expected a missing display-scale in r150'
    return updated


if __name__ == '__main__':
    stage = Path(__file__).resolve().parents[2] / 'evidence' / STAGE
    stage.mkdir(exist_ok=True)
    package(STAGE, PARENT, PARENT, (b'SMDISPLAY146 DONE', b'SMLAUNCH150 HANDOFF'), __file__,
            expected_executables=17, tree_transform=display_scale, output_date='2026-11-22',
            reuse_parent_kernel=True)
