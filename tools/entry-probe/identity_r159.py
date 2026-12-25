"""Apply GF's typed iPhone X product identity to the verified r158 ADT."""
from functools import partial
from hashlib import sha256, sha384
from pathlib import Path
import runpy
import sys
import tempfile

from launchservices_r158 import MARKERS, STAGE as PARENT
from package_r146 import REFERENCE
from package_r132 import package as build_image

STAGE = 'r159-phone-identity'
DATE = '2026-11-23'
GF = REFERENCE.parents[1]
SOURCE = REFERENCE / 'adt-iphone-identity.py'
PROFILE = GF / 'configs/d22ap-product.json'
REFERENCES = {
    SOURCE: '685d6791b5233740a7ca0308049eddf256236900c3d1ce7e6892224472597257',
    REFERENCE / 'adt-codec.py': 'e2f72d4230727dd9e2632f3aafefbc060f577053a0d6e23532b026d7dae54ada',
    GF / 'scripts/make-kebab-adt.py': 'ab153dd6c8126480a21f2c82f6b835621cd759906e17db9bcff30b1b9b1b0244',
    PROFILE: 'c54c39193f038859d2f3d1a3bdc40f046cb55d916527e82c2f91a4b4dbfcb1c1',
}
ROOT_IDENTITY = {'model': b'iPhone10,3\0', 'target-type': b'D22\0'}
PRODUCT_KEYS = (
    'product-name', 'product-description', 'artwork-device-idiom',
    'artwork-scale-factor', 'artwork-device-subtype', 'artwork-display-gamut',
    'compatible-device-fallback', 'thin-bezel',
)


def load_identity():
    for path, digest in REFERENCES.items():
        assert sha256(path.read_bytes()).hexdigest() == digest, path
    api = runpy.run_path(str(SOURCE))
    values, _ = api['generator'].load_iphone_product_node(PROFILE)
    source = dict(values)
    return api, {key: source[key] for key in PRODUCT_KEYS}


def phone_adt(data):
    api, product = load_identity()
    tree, used = api['codec'].parse(data)
    assert used == len(data) and api['codec'].encode(tree) == data
    assert dict(tree[0]).get('model') == b'OnePlus 8 Pro\0'
    api['set_values'](tree, ROOT_IDENTITY)
    api['set_values'](api['child'](tree, 'product', True), product)
    return api['codec'].encode(tree)


def package():
    stage = Path(__file__).resolve().parents[2] / 'evidence' / STAGE
    stage.mkdir(exist_ok=True)
    build_image(STAGE, PARENT, PARENT, MARKERS, __file__, expected_executables=17,
                tree_transform=phone_adt, output_date=DATE, reuse_parent_kernel=True)


def validate_nodes(read_nodes, old, new, manifest, product):
    def values(data):
        return {node: {name: prop['hex'] for name, prop in props.items()}
                for node, props in read_nodes(data).items()}

    expected = values(old)
    expected['/'].update({name: value.hex() for name, value in ROOT_IDENTITY.items()})
    expected.setdefault('/product', {'name': b'product\0'.hex()})
    expected['/product'].update({name: value.hex() for name, value in product.items()})
    expected['/chosen']['boot-manifest-hash'] = manifest.hex()
    if values(new) != expected:
        raise ValueError('ADT does not match the typed iPhone identity delta')


def verify(stage=STAGE, source=__file__, verify_aes_binding=None):
    from verify_r144 import BASE, B, E, P, read
    from package_r151 import PROPERTY, VALUE

    revision = stage.split('-', 1)[0]
    prev, current = E.parent / PARENT, E.parent / stage
    before = read(prev / 'r158-delivery.json')
    after = read(current / f'{revision}-delivery.json')
    binding = read(current / f'{revision}-software-binding.json')
    previous = read(prev / 'r158-software-binding.json')
    efi = read(current / 'efi-handoff.json')
    args = before['boot_args'].replace('build-tag=r158', f'build-tag={revision}')
    canonical = P['PORT']['canonical']
    assert after['source_sha256'] == sha256(Path(source).read_bytes()).hexdigest()
    assert binding['inputs'] == {**previous['inputs'], 'boot_args': args,
                                  'kernel_sha256': after['kernel_sha256']}
    assert after['software_binding_sha256'] == B['sha'](canonical(binding))
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['boot_args'] == args and after['fat_readback_verified']
    assert after['data_transport'] == before['data_transport']
    assert efi['ramdisk_data_sha256'] == before['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == before['static_trust_cache_sha256']
    assert efi['adt_defaults'] == before['adt_defaults'] == after['adt_defaults']
    assert efi['adt_chosen'] == {PROPERTY: VALUE}
    assert after['apple_executables_unchanged'] == 17
    adt, config = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml'
    kernel = P['KERNEL']
    changed = {adt, config, kernel} if verify_aes_binding else {adt, config}
    assert set(after['changed_fat_files']) == changed
    with tempfile.TemporaryDirectory(prefix='r159-readback-') as folder:
        work = Path(folder)
        old_parts, old = BASE['image_files'](before, work, 'r158.fat')
        new_parts, new = BASE['image_files'](after, work, f'{revision}.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old if key not in changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256']
        aes_check = {}
        if verify_aes_binding:
            assert after['kernel_sha256'] != before['kernel_sha256']
            aes_check = verify_aes_binding(new[kernel], new[config], revision)
        else:
            assert before['kernel_sha256'] == after['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), args.encode())
        reader = BASE['PORT']['READ_NODES']
        manifest = sha384(canonical(binding['inputs'])).digest()
        _, product = load_identity()
        pos = reader(old[adt])['/chosen']['boot-manifest-hash']['value_offset']
        uncorrected = old[adt][:pos] + manifest + old[adt][pos + len(manifest):]
        try:
            validate_nodes(reader, old[adt], uncorrected, manifest, product)
        except ValueError:
            pass
        else:
            raise AssertionError('Identity control accepted the original OnePlus model')
        validate_nodes(reader, old[adt], new[adt], manifest, product)
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
    P['write_json'](current / 'host-result.json', dict(
        passed=True, image_sha256=after['sha256'], kernel_sha256=after['kernel_sha256'],
        inherited_kernel_byte_identical=not verify_aes_binding,
        aes_boot_tag_check=aes_check, changed_fat_files=after['changed_fat_files'],
        gf_inputs={str(path.relative_to(GF)): digest for path, digest in REFERENCES.items()},
        identity={k: v.hex() for k, v in {**ROOT_IDENTITY, **product}.items()},
        old_identity_rejected=True, efi_handoff_verified=True, hardware_tested=False))
    print(f'{revision} host verification passed:', after['sha256'])


def finish():
    from finalize_r151 import DISK, ROOT, archive, image, read, write

    current = ROOT / 'evidence' / STAGE
    result = read(current / 'r159-delivery.json')
    host = read(current / 'host-result.json')
    assert host['passed'] and host['image_sha256'] == result['sha256']
    final = image(result)
    retired = image(read(current.parent / 'r156-gop-console-handoff/r156-delivery.json'))
    kept = sorted(path for path in (DISK / DATE).rglob('boot-instantnoodlep-ios16-*.img')
                  if path != retired)
    assert {path.parent.name for path in kept} == {'r157-migration-observer', PARENT, STAGE}
    write(current / 'final-image-archive.json', archive(final, 'refs/builds/r159-phone-identity-final'))
    write(current / 'retired-images.json', [archive(retired, 'refs/builds/r159-retired-r156-final')])
    retired.unlink()
    write(current / 'cleanup.json', dict(removed_exact_paths=[str(retired)],
                                         kept_boot_images=list(map(str, kept)), new_template_images=0))
    print('\n'.join(map(str, kept)))


if __name__ == '__main__':
    from migration_r157 import efi

    steps = dict(package=package, efi=partial(efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
