"""Verify the larger delivered Data RAMDisk through the existing EFI replay."""
from pathlib import Path

from package_r127 import once

HERE = Path(__file__).resolve().parent


def audit(stage='r130-data-slots', expected_default=None, expected_chosen=None, *,
          seed_module='build_r130_data'):
    path = HERE / 'audit_r127_handoff.py'
    recipe = path.read_text().replace('r127-native-data', stage)
    recipe = once(recipe, "'r127-delivery.json'", repr(stage.split('-', 1)[0] + '-delivery.json'))
    recipe = once(recipe,
                  'from build_r127_data import DATA_BYTES, OWNER_POLICY, owner_offset, qualify, verify_transport, ARTIFACT, IMAGE_NAME',
                  'from build_r127_data import OWNER_POLICY, owner_offset\n'
                  f'from {seed_module} import DATA_BYTES, qualify, verify_transport, ARTIFACT, IMAGE_NAME')
    recipe = once(recipe, '    sys.argv = [sys.argv[0]',
                  """    recipe = once(recipe, 'dir="/tmp"', 'dir="/dev/shm"')
    recipe = recipe.replace('time.monotonic() + 45', 'time.monotonic() + 60')
    sys.argv = [sys.argv[0]""")
    if expected_default is not None:
        defaults = expected_default if isinstance(expected_default, dict) else dict([expected_default])
        recipe = once(recipe, '    assert read(args, len(boot_args)) == boot_args',
                      """    assert read(args, len(boot_args)) == boot_args
    for name, value in EXPECTED_DEFAULTS.items():
        assert nodes['/defaults'][name]['hex'] == value""")
        recipe = once(recipe, '    return dict(ramdisk_data_sha256=digest.hexdigest(),',
                      """    return dict(adt_defaults=EXPECTED_DEFAULTS, ramdisk_data_sha256=digest.hexdigest(),""")
    if expected_chosen is not None:
        recipe = once(recipe, '    assert read(args, len(boot_args)) == boot_args',
                      """    assert read(args, len(boot_args)) == boot_args
    chosen_name, chosen_value = EXPECTED_CHOSEN
    assert nodes['/chosen'][chosen_name]['hex'] == chosen_value""")
        recipe = once(recipe, 'ramdisk_data_sha256=digest.hexdigest(),',
                      'adt_chosen={chosen_name: chosen_value}, ramdisk_data_sha256=digest.hexdigest(),')
    exec(compile(recipe, str(path), 'exec'), {
        '__file__': __file__, '__name__': '__main__',
        'EXPECTED_DEFAULTS': defaults if expected_default is not None else {},
        'EXPECTED_CHOSEN': expected_chosen,
    })


if __name__ == '__main__':
    audit()
