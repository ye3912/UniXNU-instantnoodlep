"""Package r127 with the original signed policy and a verified writable RAM seed."""
from pathlib import Path

from build_r127_data import compose, qualify

HERE = Path(__file__).resolve().parent
STAGE = 'r127-native-data'


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f'Cannot reuse packager around {old!r}')
    return source.replace(old, new)


if __name__ == '__main__':
    path = HERE / 'package_r118.py'
    recipe = path.read_text()
    recipe = recipe.replace('r118-systemos', STAGE).replace('/2026-11-19/' + STAGE, '/2026-11-20/' + STAGE)
    recipe = recipe.replace('r118-', 'r127-').replace('r118base', 'r127base')
    recipe = recipe.replace("PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                            "PARENT = ROOT / 'evidence/r126-launchd'")
    recipe = recipe.replace("read(PARENT / 'r117-", "read(PARENT / 'r126-")
    recipe = recipe.replace("'build-tag=r117'", "'build-tag=r126'").replace("'build-tag=r118'", "'build-tag=r127'")
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = recipe.replace("b'SMEXEC116 RESULT'", "b'SMDATA127 BIND'")
    recipe = recipe.replace("'evidence/r116-trust-cache/build/prelink.json'", "'evidence/r126-launchd/build/prelink.json'")
    recipe = once(recipe, '        old_hash = hashlib.sha384',
        '''        metadata = qualify()
        transport, transport_receipt = compose(files[OWNER], work, metadata)
        binding['inputs'].update(data_seed=transport_receipt)
        old_hash = hashlib.sha384''')
    recipe = once(recipe, "        fat = work / 'payload.fat'",
        "        updated[OWNER] = transport\n        fat = work / 'payload.fat'")
    recipe = once(recipe, 'unchanged_fat_hashes={key: B[\'sha\'](files[key]) for key in (CACHE, OWNER)},',
        "unchanged_fat_hashes={CACHE: B['sha'](files[CACHE])}, data_transport=transport_receipt,")
    exec(compile(recipe, str(path), 'exec'), {
        '__file__': __file__, '__name__': '__main__', 'compose': compose, 'qualify': qualify,
    })
