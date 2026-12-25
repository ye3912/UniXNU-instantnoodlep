"""Package the verified SystemOS cache carrier with the r124 boot materials."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r118.py').read_text()
    recipe = recipe.replace('r118-systemos-template', 'r125-carrier-template')
    recipe = recipe.replace('r118-systemos', 'r125-cache-carrier')
    recipe = recipe.replace('/2026-11-19/r125-cache-carrier', '/2026-11-20/r125-cache-carrier')
    recipe = recipe.replace('r118-', 'r125-').replace('r118base', 'r125base')
    recipe = recipe.replace("PARENT = ROOT / 'evidence/r117-static-trust-cache'", "PARENT = ROOT / 'evidence/r124-dyld-path'")
    recipe = recipe.replace("read(PARENT / 'r117-", "read(PARENT / 'r124-")
    recipe = recipe.replace("old_args.count('build-tag=r117')", "old_args.count('build-tag=r124')")
    recipe = recipe.replace("old_args.replace('build-tag=r117', 'build-tag=r118')",
                            "old_args.replace('build-tag=r124', 'build-tag=r125')")
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = recipe.replace("b'SMEXEC116 RESULT'", "b'SMCARRIER125 FILE'")
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
