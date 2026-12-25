"""Package the Mach allocation probe with the r121 boot materials."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r118.py').read_text()
    recipe = recipe.replace('r118-systemos-template', 'r122-mach-template')
    recipe = recipe.replace('r118-systemos', 'r122-mach-allocate')
    recipe = recipe.replace('/2026-11-19/r122-mach-allocate', '/2026-11-20/r122-mach-allocate')
    recipe = recipe.replace('r118-', 'r122-').replace('r118base', 'r122base')
    recipe = recipe.replace("PARENT = ROOT / 'evidence/r117-static-trust-cache'", "PARENT = ROOT / 'evidence/r121-dyld-el0'")
    recipe = recipe.replace("read(PARENT / 'r117-", "read(PARENT / 'r121-")
    recipe = recipe.replace("old_args.count('build-tag=r117')", "old_args.count('build-tag=r121')")
    recipe = recipe.replace("old_args.replace('build-tag=r117', 'build-tag=r118')",
                            "old_args.replace('build-tag=r121', 'build-tag=r122')")
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = recipe.replace("b'SMEXEC116 RESULT'", "b'SMALLOC122 %s seq='")
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
