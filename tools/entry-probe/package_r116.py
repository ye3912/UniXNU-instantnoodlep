"""Package the native TrustCache startup test with the r115 exec settings."""
from pathlib import Path

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    recipe = (HERE / 'package_r115.py').read_text()
    recipe = recipe.replace('r115-first-exec', 'r116-trust-cache')
    recipe = recipe.replace('r115-exec-template', 'r116-trust-template').replace('r115', 'r116')
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__'})
