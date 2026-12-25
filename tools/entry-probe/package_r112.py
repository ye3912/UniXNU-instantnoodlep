"""Package the r112 readonly userdata stage using the established boot chain."""
from pathlib import Path
import hashlib
import json
import sys

HERE = Path(__file__).resolve().parent


def normalize_receipts():
    root = HERE.parents[1]
    evidence = root / 'evidence/r112-userdata-mount'
    delivery = evidence / 'r112-delivery.json'
    record = json.loads(delivery.read_bytes())
    paths = [delivery, Path(record['image']).parent / 'diagnostic-manifest.json']
    for path in paths:
        item = json.loads(path.read_bytes())
        assert item['sha256'] == record['sha256']
        item.update(source_recompiled_this_round=True, adt_packaging_recompiled_kernel=False,
                    r112_package_recipe_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    r112_compile_recipe_sha256=hashlib.sha256((HERE / 'compile_r112.py').read_bytes()).hexdigest())
        path.write_text(json.dumps(item, indent=2) + '\n')


if __name__ == '__main__':
    sys.argv.append('--appos-mount-probe')
    recipe = (HERE / 'package_r93.py').read_text()
    recipe = recipe.replace('evidence/r111-appos-mount/build', 'evidence/r112-userdata-mount/build')
    recipe = recipe.replace('r111-appos-template', 'r112-userdata-template').replace('r111base', 'r112base')
    exec(compile(recipe, str(HERE / 'package_r93.py'), 'exec'), {'__file__': str(HERE / 'package_r93.py')})

    sys.argv.append('--appos-mount-probe')
    recipe = (HERE / 'package_r96.py').read_text()
    recipe = recipe.replace('r111-appos-mount', 'r112-userdata-mount').replace("'r111'", "'r112'").replace('r111base', 'r112base')
    recipe = recipe.replace("boot_args += ' in2020-appos-probe=1'",
                            "boot_args += ' in2020-appos-probe=0 in2020-userdata-probe=1'")
    anchor = '        data = before[ADT]\n'
    assert recipe.count(anchor) == 1
    change = '''        data = before[ADT]
        root_property = READ_NODES(data)['/chosen']['root-matching']
        root_match = bytes.fromhex(root_property['hex'])
        old_uuid = b'04769D26-2CA0-4825-B443-E2E5F88300F2'
        new_uuid = b'DADD93F8-DBBF-4B17-A1DF-0F11E64172F7'
        assert root_match.count(old_uuid) == 1 and new_uuid not in root_match
        offset = root_property['value_offset']
        new_match = root_match.replace(old_uuid, new_uuid)
        data = data[:offset] + new_match + data[offset + len(root_match):]
        binding['inputs']['root_match_volume_uuid'] = new_uuid.decode()
        binding['inputs']['userdata_image_sha256'] = '2c2aca3feb7585c91b80ec6b50cc1888ac9315f4c77d981566de5dd902eabefa'
'''
    recipe = recipe.replace(anchor, change)
    anchor = '    nodes = READ_NODES(files[ADT])\n'
    assert recipe.count(anchor) == 1
    recipe = recipe.replace(anchor, anchor + '''    root_match = bytes.fromhex(nodes['/chosen']['root-matching']['hex'])
    assert root_match.count(binding['inputs']['root_match_volume_uuid'].encode()) == 1
    assert b'04769D26-2CA0-4825-B443-E2E5F88300F2' not in root_match
''')
    exec(compile(recipe, str(HERE / 'package_r96.py'), 'exec'),
         {'__file__': str(HERE / 'package_r96.py'), '__name__': '__main__'})
    normalize_receipts()
