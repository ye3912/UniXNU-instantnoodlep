"""Keep three standalone images after an ADT-only release."""
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE / 'finalize_r114.py'))
ROOT, DISK, archive, sha, write = (BASE[key] for key in ('ROOT', 'DISK', 'archive', 'sha', 'write'))
STAGE = ROOT / 'evidence/r151-display-scale'


def read(path):
    return json.loads(path.read_bytes())


def image(receipt):
    prefix = '/mnt/d/ChatGPT/ios-builds/'
    assert receipt['image'].startswith(prefix)
    target = (DISK / receipt['image'].removeprefix(prefix)).resolve()
    assert target.is_relative_to(DISK) and target.suffix == '.img'
    assert sha(target.read_bytes()) == receipt['sha256']
    return target


if __name__ == '__main__':
    complete = read(STAGE / 'r151-delivery.json')
    host = read(STAGE / 'host-result.json')
    assert host['passed'] and host['image_sha256'] == complete['sha256']
    final = image(complete)
    retired = image(read(STAGE.parent / 'r148-systemos-libraries/r148-delivery.json'))
    kept = sorted(path for path in (DISK / '2026-11-22').rglob('boot-instantnoodlep-ios16-*.img')
                  if path != retired)
    assert {path.parent.name for path in kept} == {'r149-window-server', 'r150-sandbox-container', 'r151-display-scale'}
    write(STAGE / 'final-image-archive.json', archive(final, 'refs/builds/r151-display-scale-final'))
    write(STAGE / 'retired-images.json', [archive(retired, 'refs/builds/r151-retired-r148-final')])
    retired.unlink()
    write(STAGE / 'cleanup.json', dict(removed_exact_paths=[str(retired)],
                                      kept_boot_images=list(map(str, kept)), new_template_images=0))
    print('\n'.join(map(str, kept)))
