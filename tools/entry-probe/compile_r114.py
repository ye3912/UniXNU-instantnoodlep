"""Build owner-authenticated OS reads and the guarded post-devfs stop."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    owner = runpy.run_path(str(HERE / 'build_r114_owner.py'))
    recipe = (HERE / 'compile_r113.py').read_text()
    recipe = recipe.replace('r113-native-root-stage', 'r114-owner-root')
    recipe = recipe.replace("recipe = recipe.replace('r112-native-userdata-mount', 'r114-owner-root')",
                            "recipe = recipe.replace('r112-native-userdata-mount', 'r114-owner-root-aligned')")
    marker = "    exec(compile(recipe, str(HERE / 'compile_r112.py'), 'exec'),"
    assert recipe.count(marker) == 1
    recipe = recipe.replace(marker,
        '''    recipe = recipe.replace("'COMPILE_WINDOWS': compile_windows", "'COMPILE_WINDOWS': OWNER_WINDOWS")
''' + marker)
    marker = "'ROOT_CONSUMER': root_consumer}"
    assert recipe.count(marker) == 1
    recipe = recipe.replace(marker, "'ROOT_CONSUMER': OWNER_CONSUMER, 'OWNER_WINDOWS': OWNER_WINDOWS}")
    exec(compile(recipe, str(HERE / 'compile_r113.py'), 'exec'),
         {'__file__': str(HERE / 'compile_r113.py'), '__name__': '__main__',
          'OWNER_WINDOWS': owner['compile_windows'], 'OWNER_CONSUMER': owner['root_consumer']})
