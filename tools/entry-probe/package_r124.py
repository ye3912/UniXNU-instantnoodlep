"""Package the corrected dyld path observer with the r123 boot materials."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r118.py').read_text()
    recipe = recipe.replace('r118-systemos-template', 'r124-dyld-template')
    recipe = recipe.replace('r118-systemos', 'r124-dyld-path')
    recipe = recipe.replace('/2026-11-19/r124-dyld-path', '/2026-11-20/r124-dyld-path')
    recipe = recipe.replace('r118-', 'r124-').replace('r118base', 'r124base')
    recipe = recipe.replace("PARENT = ROOT / 'evidence/r117-static-trust-cache'", "PARENT = ROOT / 'evidence/r123-native-pan'")
    recipe = recipe.replace("read(PARENT / 'r117-", "read(PARENT / 'r123-")
    recipe = recipe.replace("old_args.count('build-tag=r117')", "old_args.count('build-tag=r123')")
    recipe = recipe.replace("old_args.replace('build-tag=r117', 'build-tag=r118')",
                            "old_args.replace('build-tag=r123', 'build-tag=r124')")
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = recipe.replace("b'SMEXEC116 RESULT'", "b'SMEL0120 OPEN code=%u errno=%d fd=%d dirfd=%d path=%s'")
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
