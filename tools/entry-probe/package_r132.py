"""Package a kernel update with the parent's APFS and ADT configuration by default."""
import gzip
import json
from pathlib import Path

from package_r127 import once

HERE = Path(__file__).resolve().parent


def read_plan(path):
    if path.is_file():
        return json.loads(path.read_text())
    with gzip.open(path.with_suffix('.json.gz'), 'rt') as stream:
        return json.load(stream)


def package(stage='r132-class-d', parent='r131-apfs-defaults', prelink='r130-data-slots',
            markers=(b'SMPROT132 CLASSES', b'SMPROT132 CLASS_IO'), source=__file__,
            additional_executables=None, expected_executables=14, tree_transform=None,
            output_date='2026-11-21', reuse_parent_kernel=False, *,
            parent_build_tag=None, data_transport=None):
    revision = stage.split('-', 1)[0]
    previous_revision = parent.split('-', 1)[0]
    path = HERE / 'package_r118.py'
    recipe = path.read_text().replace('r118-systemos', stage)
    recipe = recipe.replace('/2026-11-19/' + stage, '/' + output_date + '/' + stage)
    recipe = recipe.replace('r118-', revision + '-').replace('r118base', revision + 'base')
    recipe = once(recipe, "PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                  f"PARENT = ROOT / 'evidence/{parent}'")
    recipe = recipe.replace("read(PARENT / 'r117-", f"read(PARENT / '{previous_revision}-")
    recipe = recipe.replace("'build-tag=r117'", repr('build-tag=' + (parent_build_tag or previous_revision)))
    recipe = recipe.replace("'build-tag=r118'", repr('build-tag=' + revision))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, markers)))
    recipe = once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                  f"READ_PLAN(ROOT / 'evidence/{prelink}/build/prelink.json')")
    recipe = once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                  "assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']")
    recipe = once(recipe, "        nodes = READ(actual[ADT])",
                  """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = once(recipe, "changed_fat_files=list(updated),",
                  "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
                  " adt_defaults=parent['adt_defaults'],")
    recipe = once(recipe, '        assert count == 14', f'        assert count == {expected_executables}')
    recipe = once(recipe, '        OUT.mkdir()', '        OUT.mkdir(parents=True)')
    if data_transport is not None:
        recipe = once(recipe, '        old_hash = hashlib.sha384',
                      """        transport, transport_receipt = DATA_TRANSPORT(work, binding['inputs'])
        binding['inputs']['data_seed'] = transport_receipt
        old_hash = hashlib.sha384""")
        recipe = once(recipe, "        fat = work / 'payload.fat'",
                      "        updated[OWNER] = transport\n        fat = work / 'payload.fat'")
        recipe = once(recipe, "data_transport=parent['data_transport']",
                      "data_transport=transport_receipt")
    if tree_transform is not None:
        recipe = once(recipe, '        tree = files[ADT]',
                      '        tree = TREE_TRANSFORM(files[ADT])')
    if reuse_parent_kernel:
        recipe = once(recipe, """    if not (E / 'build/delivery.json').exists():
        build_template()
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
""", "    assert (PARENT / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')\n")
        recipe = once(recipe, "    template = read(E / 'build/delivery.json')", "    template = parent")
        recipe = once(recipe, "        plan = read(E / 'build/prelink.json')", "        plan = old_plan")
        recipe = once(recipe, 'updated = {KERNEL: new_files[KERNEL], ADT: tree',
                      'updated = {ADT: tree')
        recipe = once(recipe, "unchanged_fat_hashes={key: B['sha'](files[key]) for key in (CACHE, OWNER)}",
                      "unchanged_fat_hashes={key: B['sha'](files[key]) for key in (KERNEL, CACHE, OWNER)}")
    if data_transport is not None:
        recipe = once(recipe, "CACHE, OWNER)}", "CACHE,)}")
    if additional_executables is not None:
        recipe = once(recipe, '        count = 0\n', '        count = 0\n        added = {}\n')
        recipe = once(recipe, "            old_entry, = [row for row in old_plan['extents']",
                      """            name = entry['module']
            if name in ADDITIONAL:
                assert name not in added
                added[name] = B['sha'](BASE['at'](new_files[KERNEL], entry['va'], entry['size']))
                continue
            old_entry, = [row for row in old_plan['extents']""")
        recipe = once(recipe, f'        assert count == {expected_executables}',
                      f'        assert count == {expected_executables} and added == ADDITIONAL')
        recipe = once(recipe, '                       source_sha256=',
                      '                       additional_apple_executables=added,\n                       source_sha256=')
    exec(compile(recipe, str(path), 'exec'),
         {'__file__': source, '__name__': '__main__', 'ADDITIONAL': additional_executables,
          'TREE_TRANSFORM': tree_transform, 'READ_PLAN': read_plan, 'DATA_TRANSPORT': data_transport})


if __name__ == '__main__':
    package()
