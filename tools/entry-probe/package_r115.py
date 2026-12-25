"""Keep the r114 signed policy carrier and select the r115 PID 1 probe."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r114.py').read_text()
    recipe = recipe.replace('r114-owner-policy', '@OWNER_POLICY@')
    recipe = recipe.replace('r114-owner-root', 'r115-first-exec')
    recipe = recipe.replace('r114-owner-template', 'r115-exec-template').replace('r114', 'r115')
    recipe = recipe.replace('@OWNER_POLICY@', 'r114-owner-policy')
    marker = 'native-ufs-owner-trust=1'
    assert recipe.count(marker) == 1
    recipe = recipe.replace(marker, marker + ' in2020-first-exec=1 launchdsuffix=release')
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
