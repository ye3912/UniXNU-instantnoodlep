"""Verify archive readback and retain the three latest standalone boot images."""
import gzip
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE / 'finalize_r114.py'))
DISK, E = BASE['DISK'], BASE['ROOT'] / 'evidence/r121-dyld-el0'
archive, write, sha = (BASE[key] for key in ('archive', 'write', 'sha'))


def load(path):
    return json.loads(path.read_bytes())


def image(path):
    return DISK / path['image'].removeprefix('/mnt/d/ChatGPT/ios-builds/')


def main():
    host = load(E / 'host-result.json')
    final = load(E / 'r121-delivery.json')
    assert host['passed'] and host['image_sha256'] == final['sha256']
    previous = load(E.parent / 'r118-systemos/r118-delivery.json')
    template = load(E / 'build/delivery.json')
    targets = [(image(previous), previous['sha256'], 'r121-retired-r118-final'),
               (image(template), template['sha256'], 'r121-retired-template')]
    retiring = {target[0] for target in targets}
    kept = sorted(path for date in ('2026-11-19', '2026-11-20')
                  for path in (DISK / date).rglob('boot-instantnoodlep-ios16-*.img')
                  if path not in retiring)
    assert len(kept) == 3 and {item.parent.name for item in kept} == {'r119-dyld-start', 'r120-dyld-discovery', 'r121-dyld-el0'}
    records = []
    for path, digest, ref in targets:
        assert path.resolve().is_relative_to(DISK) and sha(path.read_bytes()) == digest
        records.append(archive(path, 'refs/builds/' + ref))
    write(E / 'retired-images.json', records)

    template_dir = targets[1][0].parent
    manifests = [template_dir / name for name in ('boot.json', 'diagnostic-manifest.json')]
    for manifest in manifests:
        with (E / ('template-' + manifest.name)).open('xb') as stream:
            stream.write(manifest.read_bytes())
        assert (E / ('template-' + manifest.name)).read_bytes() == manifest.read_bytes()
    assert (E / 'template-diagnostic-manifest.json').read_bytes() == (E / 'build/delivery.json').read_bytes()
    full = archive(image(final), 'refs/builds/r121-dyld-el0-final')
    assert full['sha256'] == host['image_sha256']
    write(E / 'final-image-archive.json', full)

    removed = [item[0] for item in targets] + manifests
    for path in removed:
        assert path.resolve().is_relative_to(DISK)
        path.unlink()
    assert not list(template_dir.iterdir())
    template_dir.rmdir()

    compressed = []
    for source in sorted((E / 'build').iterdir()):
        limit = {'.json': 200_000, '.txt': 10_000}.get(source.suffix)
        if limit is None or not source.is_file() or source.stat().st_size <= limit:
            continue
        data = source.read_bytes()
        dest = source.with_name(source.name + '.gz')
        with dest.open('xb') as stream:
            stream.write(gzip.compress(data, mtime=0))
        assert gzip.decompress(dest.read_bytes()) == data
        compressed.append(dict(source=source.name, archive=dest.name, bytes=len(data), sha256=sha(data)))
        source.unlink()
    write(E / 'cleanup.json', dict(removed_exact_paths=[str(path) for path in removed],
                                  kept_boot_images=[str(path) for path in kept], compressed_evidence=compressed))
    print('\n'.join(str(path) for path in kept))


if __name__ == '__main__':
    main()
