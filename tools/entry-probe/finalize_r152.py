"""Keep the last three standalone images after verifying r152."""
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent

def finalize(stage, retire_stage, kept, output_date='2026-11-22'):
    path = HERE / 'finalize_r121.py'
    revision, retired = stage.split('-', 1)[0], retire_stage.split('-', 1)[0]
    recipe = path.read_text(encoding='utf-8').replace('r121-dyld-el0', stage)
    recipe = recipe.replace('r121-delivery', f'{revision}-delivery')
    recipe = recipe.replace('r118-systemos/r118-delivery', f'{retire_stage}/{retired}-delivery')
    recipe = recipe.replace('r121-retired-r118', f'{revision}-retired-{retired}')
    recipe = recipe.replace('r121-retired-template', f'{revision}-retired-template')
    start, end = date(2026, 11, 19), date.fromisoformat(output_date)
    dates = tuple((start + timedelta(days=offset)).isoformat()
                  for offset in range((end - start).days + 1))
    recipe = recipe.replace("('2026-11-19', '2026-11-20')", repr(dates))
    recipe = recipe.replace("{'r119-dyld-start', 'r120-dyld-discovery', '" + stage + "'}",
                            '{' + ', '.join(map(repr, kept)) + '}')
    recipe = recipe.replace("{'.json': 200_000, '.txt': 10_000}",
                            "{'.json': 200_000, '.patch': 200_000, '.txt': 10_000}")
    exec(compile(recipe, str(path), 'exec'), {'__file__': str(path), '__name__': '__main__'})


if __name__ == '__main__':
    finalize('r152-nonce-init', 'r149-window-server',
             ('r150-sandbox-container', 'r151-display-scale', 'r152-nonce-init'))
