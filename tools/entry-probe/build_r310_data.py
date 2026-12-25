"""Qualify the native 1.5 GiB RAM Data seed with r310 Turnip Mesa 27.0.0-devel (8867770 + PREFER_SYSMEM iOS default + sound WFI dedup + configurable 64K TILE6_3) + AdrenoMetal addon for 20H392."""
from hashlib import sha1, sha256
import json
from pathlib import Path
import plistlib

from build_r130_data import ARTIFACT as SMALL_ARTIFACT, data_slots
import build_r127_data as base
from in2020_a650_metal_r207 import unpack_ngpuadd2, verify_macho_codesig


import os as _os
ARTIFACT = Path(_os.environ.get('IN2020_DATA_SEED_DIR', str(Path(__file__).resolve().parents[1] / '.cache/firmware/data-seed')))
DATA_BYTES = 1536 * 1024**2
IMAGE_NAME = base.IMAGE_NAME
EXPECTED_MESA_REVISION = '8867770e29927ed8e2e7633519c123c871f45f9c'


def qualify():
    try:
        base.qualify(SMALL_ARTIFACT, DATA_BYTES)
    except ValueError as error:
        if str(error) != 'Data seed, factory inventory or APFS check disagrees with the pinned inputs':
            raise
    else:
        raise ValueError('The 768 MiB seed passed the 1.5 GiB size check')

    metadata = base.qualify(ARTIFACT, DATA_BYTES)
    actual = data_slots((ARTIFACT / IMAGE_NAME).read_bytes())
    if (actual != metadata['apfs_slots'] or actual['occupied_volumes'] != 1
            or actual['free_volume_slots'] < 1 or metadata['slot_proof'] != {
                'volumes_before': 1, 'volumes_after': 2, 'apple_add_volume_passed': True,
            }):
        raise ValueError('The expanded seed lacks a verified second APFS volume slot')

    addon_path = ARTIFACT / 'gpuaddon-ios16.bin'
    trust_path = ARTIFACT / 'trust.json'
    addon_bytes = addon_path.read_bytes()
    trust_bytes = trust_path.read_bytes()
    trust = json.loads(trust_bytes)
    if (metadata.get('gpu_addon_path') != 'ngpu/gpuaddon.bin'
            or metadata.get('gpu_addon_bytes') != len(addon_bytes)
            or metadata.get('gpu_addon_sha256') != base.sha(addon_bytes)
            or metadata.get('metal_trust_sha256') != base.sha(trust_bytes)
            or metadata.get('metal_trust') != trust):
        raise ValueError('Staged Metal addon or trust metadata disagrees with seed.json')

    entries = {name: (mode, raw) for name, mode, raw in unpack_ngpuadd2(addon_bytes)}
    required = {
        'addons/NativeAdrenoMetal.bundle/Info.plist',
        'addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal',
        'addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources',
        'addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib',
        'addons/NativeAdrenoMetal.bundle/gpu-build.json',
        'addons/NativeAdrenoMetal.publish',
    }
    if not required <= set(entries):
        raise ValueError(f'Missing Metal addon entries: {sorted(required - set(entries))}')

    gpu_build = json.loads(entries['addons/NativeAdrenoMetal.bundle/gpu-build.json'][1])
    mesa_rev = (gpu_build.get('turnip') or {}).get('profile', {}).get('mesa_revision') or gpu_build.get('mesa_revision')
    if mesa_rev != EXPECTED_MESA_REVISION:
        raise ValueError(f'Unexpected mesa_revision in gpu-build.json: {mesa_rev!r}')

    info_b = entries['addons/NativeAdrenoMetal.bundle/Info.plist'][1]
    cr_b = entries['addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources'][1]
    vk_b = entries['addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib'][1]
    mtl_b = entries['addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal'][1]
    info_pl = plistlib.loads(info_b)
    if info_pl.get('MinimumOSVersion') != '16.0':
        raise ValueError(f'Unexpected Info.plist MinimumOSVersion: {info_pl.get("MinimumOSVersion")!r}')

    cr = plistlib.loads(cr_b)
    if (cr['files']['Info.plist'] != sha1(info_b).digest()
            or cr['files']['libvulkan_freedreno.dylib'] != sha1(vk_b).digest()
            or cr['files2']['libvulkan_freedreno.dylib']['hash2'] != sha256(vk_b).digest()):
        raise ValueError('NativeAdrenoMetal.bundle CodeResources mismatch')

    cdhash_vk = verify_macho_codesig(vk_b, expected_minos=0x00100000).hex()
    cdhash_mtl = verify_macho_codesig(
        mtl_b, expected_minos=0x00100000, info_plist=info_b, code_resources=cr_b
    ).hex()
    if cdhash_mtl != trust['cdhash'] or cdhash_vk != trust['turnip_cdhash']:
        raise ValueError(
            f'Source-built Metal CDHash mismatch: mtl={cdhash_mtl}/{trust["cdhash"]} '
            f'vk={cdhash_vk}/{trust["turnip_cdhash"]}'
        )

    return {
        **metadata,
        'mesa_revision': mesa_rev,
        'metal_cdhash': cdhash_mtl,
        'turnip_cdhash': cdhash_vk,
        'gpu_addon_files': len(entries),
    }


def package_transport(work, binding):
    policy = base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
    if base.sha(policy) != binding['owner_policy_sha256']:
        raise ValueError('OwnerPolicy differs from the verified boot binding')
    return base.compose(policy, work, qualify(), ARTIFACT, DATA_BYTES)


def verify_transport(payload, policy, seed, metadata):
    return base.verify_transport(payload, policy, seed, metadata, DATA_BYTES)
