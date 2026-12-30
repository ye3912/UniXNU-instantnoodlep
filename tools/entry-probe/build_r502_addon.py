"""Build and verify the r502 zero-Vulkan NativeMetal NGPUADD2 addon (Mesa ir3 Wave 3 + async non-fsync PSO/AIR cache + A650 quad overdraw skip VSC)."""
from hashlib import sha1, sha256
import json
from pathlib import Path
import plistlib
import struct
import zlib

from in2020_a650_metal_r207 import unpack_ngpuadd2, verify_macho_codesig


import os as _os
BUNDLE_DIR = Path(_os.environ.get('IN2020_NATIVEMETAL_BUNDLE_DIR', str(Path(__file__).resolve().parents[2] / '.cache/firmware/nativemetal-a650-ios16-r502')))
ADDON_PATH = BUNDLE_DIR / 'gpuaddon-ios16.bin'
TRUST_PATH = BUNDLE_DIR / 'trust.json'
EXPECTED_CHIP_ID = '0x06050002'
EXPECTED_MESA_COMMIT = '85fda3b36405bcaea8bffc64aa4f2651dc90770d'
EXPECTED_CDHASH = '346169a22b77a3ef2f7d149eda0e88684f67a570'


def _pad8(data: bytes) -> bytes:
    rem = len(data) & 7
    return data if rem == 0 else data + b'\x00' * (8 - rem)


def pack_ngpuadd2(entries) -> bytes:
    chunks = []
    total = 24
    for name, mode, raw in entries:
        nb_b = name.encode('utf-8') + b'\x00'
        pk = zlib.compress(raw, 9)
        hdr = struct.pack('<IIQQ', len(nb_b), mode, len(raw), len(pk))
        rec = hdr + _pad8(nb_b) + _pad8(pk)
        chunks.append(rec)
        total += len(rec)
    header = struct.pack('<8sIIQ', b'NGPUADD2', len(entries), 0, total)
    blob = header + b''.join(chunks)
    assert len(blob) == total
    return blob


def build_and_verify():
    bundle = BUNDLE_DIR / 'NativeAdrenoMetal.bundle'
    trust = json.loads(TRUST_PATH.read_text(encoding='utf-8'))
    assert trust['cdhash'] == EXPECTED_CDHASH, trust
    assert trust['chip_id'] == EXPECTED_CHIP_ID, trust
    assert trust['minimum_os'] == '16.0', trust
    assert trust['page_size'] == 4096, trust

    info_b = (bundle / 'Info.plist').read_bytes()
    mtl_b = (bundle / 'NativeAdrenoMetal').read_bytes()
    cr_b = (bundle / '_CodeSignature' / 'CodeResources').read_bytes()
    gb_b = (bundle / 'gpu-build.json').read_bytes()

    info_pl = plistlib.loads(info_b)
    assert info_pl.get('MinimumOSVersion') == '16.0', info_pl
    assert info_pl.get('NSPrincipalClass') == 'NativeAdrenoMetalDevice', info_pl

    gb = json.loads(gb_b.decode('utf-8'))
    assert gb.get('target') == 'ios16-arm64', gb
    assert gb.get('chip_id') == EXPECTED_CHIP_ID, gb
    assert gb.get('mesa_commit') == EXPECTED_MESA_COMMIT, gb
    assert gb.get('pac') is False, gb

    cr = plistlib.loads(cr_b)
    assert cr['files']['Info.plist'] == sha1(info_b).digest()
    assert cr['files']['gpu-build.json'] == sha1(gb_b).digest()
    assert cr['files2']['gpu-build.json']['hash2'] == sha256(gb_b).digest()

    cdhash = verify_macho_codesig(
        mtl_b, expected_minos=0x00100000, info_plist=info_b, code_resources=cr_b
    ).hex()
    assert cdhash == EXPECTED_CDHASH == trust['cdhash']
    assert sha256(mtl_b).hexdigest() == trust['executable_sha256']
    assert len(mtl_b) == trust['executable_bytes']

    entries = [
        ('addons/NativeAdrenoMetal.bundle/Info.plist', 0o644, info_b),
        ('addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal', 0o755, mtl_b),
        ('addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources', 0o644, cr_b),
        ('addons/NativeAdrenoMetal.bundle/gpu-build.json', 0o644, gb_b),
        ('addons/NativeAdrenoMetal.publish', 0o644, b'1\n'),
    ]
    blob = pack_ngpuadd2(entries)
    roundtrip = unpack_ngpuadd2(blob)
    assert len(roundtrip) == len(entries)
    for (n0, m0, d0), (n1, m1, d1) in zip(entries, roundtrip):
        assert (n0, m0, d0) == (n1, m1, d1)

    ADDON_PATH.write_bytes(blob)
    meta = dict(
        addon_path=str(ADDON_PATH),
        addon_bytes=len(blob),
        addon_sha256=sha256(blob).hexdigest(),
        addon_files=len(entries),
        metal_cdhash=cdhash,
        executable_bytes=len(mtl_b),
        executable_sha256=trust['executable_sha256'],
        mesa_commit=gb['mesa_commit'],
        native_metal_head=gb['native_metal_head'],
    )
    print('r502 addon verified:', json.dumps(meta, indent=2))
    return meta


def qualify():
    assert ADDON_PATH.is_file(), f'Missing r502 addon: {ADDON_PATH}'
    blob = ADDON_PATH.read_bytes()
    trust = json.loads(TRUST_PATH.read_text(encoding='utf-8'))
    entries = {name: (mode, raw) for name, mode, raw in unpack_ngpuadd2(blob)}
    expected_keys = {
        'addons/NativeAdrenoMetal.bundle/Info.plist',
        'addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal',
        'addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources',
        'addons/NativeAdrenoMetal.bundle/gpu-build.json',
        'addons/NativeAdrenoMetal.publish',
    }
    assert set(entries) == expected_keys, sorted(entries)
    assert 'addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib' not in entries
    info_b = entries['addons/NativeAdrenoMetal.bundle/Info.plist'][1]
    mtl_b = entries['addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal'][1]
    cr_b = entries['addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources'][1]
    gb_b = entries['addons/NativeAdrenoMetal.bundle/gpu-build.json'][1]
    cdhash = verify_macho_codesig(
        mtl_b, expected_minos=0x00100000, info_plist=info_b, code_resources=cr_b
    ).hex()
    assert cdhash == EXPECTED_CDHASH == trust['cdhash']
    gb = json.loads(gb_b.decode('utf-8'))
    assert gb['mesa_commit'] == EXPECTED_MESA_COMMIT and gb['pac'] is False
    return dict(
        addon_bytes=len(blob),
        addon_sha256=sha256(blob).hexdigest(),
        addon_files=len(entries),
        metal_cdhash=cdhash,
        executable_bytes=len(mtl_b),
        executable_sha256=sha256(mtl_b).hexdigest(),
        mesa_commit=gb['mesa_commit'],
        native_metal_head=gb['native_metal_head'],
    )


if __name__ == '__main__':
    build_and_verify()
