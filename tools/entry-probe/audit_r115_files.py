"""Read launchd/dyld from the delivered APFS image and verify every code slot."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / 'evidence/r115-first-exec'


def code_slots(data, include_cdhash=False):
    magic, cpu, subtype, filetype, commands, command_bytes, _, _ = struct.unpack_from('<8I', data)
    assert magic == 0xfeedfacf and cpu == 0x100000c
    pos, command_end = 32, 32 + command_bytes
    assert command_end <= len(data)
    signatures = []
    for _ in range(commands):
        assert pos + 8 <= command_end
        kind, size = struct.unpack_from('<II', data, pos)
        assert size >= 8 and not size % 8 and pos + size <= command_end
        if kind == 0x1d:
            assert size == 16
            signatures.append(struct.unpack_from('<II', data, pos + 8))
        pos += size
    assert pos == command_end
    (offset, size), = signatures
    assert command_end <= offset and 12 <= size <= len(data) - offset
    signature = data[offset:offset + size]
    magic, length, indexes = struct.unpack_from('>III', signature)
    assert magic == 0xfade0cc0 and 12 + indexes * 8 <= length <= size
    slots = []
    for i in range(indexes):
        kind, relative = struct.unpack_from('>II', signature, 12 + i * 8)
        assert 12 + indexes * 8 <= relative <= length - 8
        if kind != 0 and not 0x1000 <= kind < 0x1005:
            continue
        tag, extent, version, _, hashes, _, special, count, limit = struct.unpack_from('>9I', signature, relative)
        hash_size, hash_type, _, shift = struct.unpack_from('4B', signature, relative + 36)
        assert tag == 0xfade0c02 and 48 <= extent <= length - relative and version >= 0x20100
        assert (hash_size, hash_type, shift) == (32, 2, 12)
        assert struct.unpack_from('>I', signature, relative + 44)[0] == 0
        assert 44 + special * hash_size <= hashes and hashes + count * hash_size <= extent
        assert limit == offset and count == (limit + 4095) // 4096
        for index in range(count):
            start = relative + hashes + index * hash_size
            actual = hashlib.sha256(data[index * 4096:min((index + 1) * 4096, limit)]).digest()
            if actual != signature[start:start + hash_size]:
                raise ValueError(f'CodeDirectory hash mismatch at code slot {index}')
        row = dict(type=kind, shift=shift, sha256_slots=count, code_limit=limit)
        if include_cdhash:
            row['cdhash'] = hashlib.sha256(signature[relative:relative + extent]).digest()[:20].hex()
        slots.append(row)
    assert slots and slots[0]['type'] == 0
    return dict(cpu_subtype=hex(subtype), filetype=filetype, signature_offset=offset,
                signature_bytes=size, signature_sha256=hashlib.sha256(signature).hexdigest(),
                code_directories=slots)


def read_executables(paths=None):
    verify = runpy.run_path(str(ROOT / 'tools/verify-ios16-userdata.py'))
    reference = verify['REFERENCE']
    probe = runpy.run_path(str(reference / 'probe-ios-apfs.py'))
    files = runpy.run_path(str(reference / 'apfs-get.py'))
    files['lzvn_decode'].__globals__['lzfse_module'] = lambda: SimpleNamespace(
        decompress=lambda data: subprocess.run(['/opt/unixnu-linux/bin/lzfse', '-decode'],
                                               input=data, capture_output=True, check=True).stdout)
    identities = json.loads((ROOT / 'evidence/apfs-20H392-host/volume-identities.json').read_bytes())['inputs']['OS']
    receipt_bytes = (ROOT / 'evidence/userdata-20H392/readback-verification.json').read_bytes()
    receipt = json.loads(receipt_bytes)
    assert receipt['passed'] and receipt['image_sha256'] == '2c2aca3feb7585c91b80ec6b50cc1888ac9315f4c77d981566de5dd902eabefa'
    base = Path('/mnt/d/ChatGPT/ios-builds/2026-11-19/ios16-20H392-userdata')
    image, = base.rglob('userdata-root.img')
    with image.open('rb') as stream:
        assert image.stat().st_size == receipt['image_bytes']
        windows = verify['header_windows'](stream.read(4096), image.stat().st_size, 236009631744)
        assert windows == receipt['windows']
        disk = verify['Window'](stream, windows[0]['offset'], windows[0]['size'])
        verify['check_gpt'](disk, identities)
        container = probe['APFS'](disk, identities['container_offset_in_decoded_stream'])
        container.open_container()
        container.open_volume()
        fs = files['FSTree'](container)
        known = {sample['path']: sample['sha256'] for sample in identities['checked_files']}
        if paths is None:
            paths = [path for path in known if path in ('/usr/lib/dyld', '/sbin/launchd')]
        for path in paths:
            data = files['extract'](fs, path)['data']
            if path in known:
                assert hashlib.sha256(data).hexdigest() == known[path]
            yield path, data


def main():
    rows = []
    for path, data in read_executables():
        bad = bytearray(data)
        bad[4096] ^= 1
        try:
            code_slots(bad)
        except ValueError as error:
            assert str(error) == 'CodeDirectory hash mismatch at code slot 1'
        else:
            raise AssertionError(f'{path}: modified code slot was accepted')
        rows.append(dict(path=path, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                         altered_slot_rejected=True, **code_slots(data)))
    assert {row['path'] for row in rows} == {'/sbin/launchd', '/usr/lib/dyld'}
    receipt = ROOT / 'evidence/userdata-20H392/readback-verification.json'
    result = dict(files=rows, native_amfi_executed=False, shared_cache_checked=False,
                  reference_receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest())
    encoded = json.dumps(result, indent=2) + '\n'
    output = EVIDENCE / 'host-exec-files.json'
    if output.exists():
        assert output.read_text() == encoded
    else:
        with output.open('x') as stream:
            stream.write(encoded)
    print(encoded)


if __name__ == '__main__':
    main()
