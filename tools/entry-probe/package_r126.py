"""Package the post-mapping launchd stage with the r125 boot materials."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r118.py').read_text()
    recipe = recipe.replace('r118-systemos-template', 'r126-launchd-template')
    recipe = recipe.replace('r118-systemos', 'r126-launchd')
    recipe = recipe.replace('/2026-11-19/r126-launchd', '/2026-11-20/r126-launchd')
    recipe = recipe.replace('r118-', 'r126-').replace('r118base', 'r126base')
    recipe = recipe.replace("PARENT = ROOT / 'evidence/r117-static-trust-cache'", "PARENT = ROOT / 'evidence/r125-cache-carrier'")
    recipe = recipe.replace("read(PARENT / 'r117-", "read(PARENT / 'r125-")
    recipe = recipe.replace("old_args.count('build-tag=r117')", "old_args.count('build-tag=r125')")
    recipe = recipe.replace("old_args.replace('build-tag=r117', 'build-tag=r118')",
                            "old_args.replace('build-tag=r125', 'build-tag=r126')")
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = recipe.replace("b'SMEXEC116 RESULT'", "b'SMBOOT126 RESUME'")
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
