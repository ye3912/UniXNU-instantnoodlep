"""Package the board-wide PAN repair with the existing r122 boot materials."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r118.py').read_text()
    recipe = recipe.replace('r118-systemos-template', 'r123-pan-template')
    recipe = recipe.replace('r118-systemos', 'r123-native-pan')
    recipe = recipe.replace('/2026-11-19/r123-native-pan', '/2026-11-20/r123-native-pan')
    recipe = recipe.replace('r118-', 'r123-').replace('r118base', 'r123base')
    recipe = recipe.replace("PARENT = ROOT / 'evidence/r117-static-trust-cache'", "PARENT = ROOT / 'evidence/r122-mach-allocate'")
    recipe = recipe.replace("read(PARENT / 'r117-", "read(PARENT / 'r122-")
    recipe = recipe.replace("old_args.count('build-tag=r117')", "old_args.count('build-tag=r122')")
    recipe = recipe.replace("old_args.replace('build-tag=r117', 'build-tag=r118')",
                            "old_args.replace('build-tag=r122', 'build-tag=r123')")
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = recipe.replace("b'SMEXEC116 RESULT'", "b'SMPAN123 PRE_EXEC'")
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
