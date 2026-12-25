"""Qualify the 20H392 seed and compose the bounded DarwinBoot RAMDisk transport."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EVIDENCE = ROOT / 'evidence/r127-data-seed'
ARTIFACT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-20/r127-data-seed')
CORE = Path('/home/ye3912/unixnu-work/UniXNU-ios16')
OWNER_POLICY = Path('/mnt/d/ChatGPT/ios-builds/2026-11-19/r114-owner-policy/policy.json')
PAGE = 4096
DATA_BYTES = 256 * 1024**2
IMAGE_NAME = 'data-20H392.dbr'
MANIFEST_NAME = 'expected-var-20H392.json'


def packer():
    sys.path.insert(0, str(CORE / 'drivers/DarwinBoot/Test'))
    import packed_ramdisk
    return packed_ramdisk


def sha(data):
    return hashlib.sha256(data).hexdigest()


def qualify(directory=ARTIFACT, expected_bytes=DATA_BYTES):
    claimed = json.loads((directory / 'seed.json').read_bytes())
    seed = directory / IMAGE_NAME
    actual, header = packer().inspect(seed)
    inventory = (EVIDENCE / MANIFEST_NAME).read_bytes()
    manifest = json.loads(inventory)
    fsck = (directory / 'fsck-apfs.log').read_bytes()
    if (not actual['packed'] or actual['bytes'] != expected_bytes or
        any(value != claimed.get(key) for key, value in actual.items()) or
        header[32:36] != b'NXSB' or struct.unpack_from('<IQ', header, 36) != (PAGE, expected_bytes // PAGE) or
        (directory / MANIFEST_NAME).read_bytes() != inventory or claimed['expected_var_sha256'] != sha(inventory) or
        claimed['source_build'] != '20H392' or claimed['source_os_member'] != manifest['source_member'] or
        claimed['source_os_sha256'] != manifest['source_member_sha256'] or
        claimed['source_launchd_sha256'] != manifest['launchd_sha256'] or
        claimed['source_entries'] != len(manifest['entries']) or
        not claimed['apple_fsck_passed'] or not claimed['initial_tree_content_and_posix_metadata_checked'] or
        not claimed['guest_mutable'] or claimed['persistent'] or claimed['owner_keybag_created'] or
        claimed['os_inputs_modified'] or b'appears to be OK' not in fsck):
        raise ValueError('Data seed, factory inventory or APFS check disagrees with the pinned inputs')
    return {**claimed, 'volume_uuid': str(uuid.UUID(claimed['volume_uuid'])).upper(), 'fsck_sha256': sha(fsck)}


def owner_offset():
    policy_bytes = json.loads(OWNER_POLICY.read_bytes())['policy_bytes']
    return (policy_bytes + PAGE - 1) & ~(PAGE - 1)


def verify_transport(payload, policy, seed, metadata, expected_bytes=DATA_BYTES):
    packed = packer()
    size, extents = packed.regions(payload)
    start = owner_offset()
    if size != start + expected_bytes or len(policy) > start:
        raise ValueError('Unexpected Data transport length')
    owner_padded = bytearray(start)
    data_extents = []
    for offset, data in extents:
        if offset < start:
            within = min(len(data), start - offset)
            owner_padded[offset:offset + within] = data[:within]
        else:
            within = 0
        if within < len(data):
            data_extents.append((offset + within - start, data[within:]))
    if owner_padded[:len(policy)] != policy or any(owner_padded[len(policy):]):
        raise ValueError('Owner policy or its alignment padding changed')
    if packed.logical_hash(expected_bytes, data_extents) != metadata['sha256']:
        raise ValueError('Data slice does not contain the qualified seed')
    source_size, source_extents = packed.regions(seed)
    if source_size != expected_bytes:
        raise ValueError('Data source has the wrong expanded length')
    if source_extents != data_extents:
        # The official packer may merge or split extents at different chunk boundaries.
        if packed.logical_hash(source_size, source_extents) != metadata['sha256']:
            raise ValueError('Data seed changed before packing')
    return dict(encoded_bytes=len(payload), encoded_sha256=sha(payload), expanded_bytes=size,
                owner_bytes=len(policy), owner_sha256=sha(policy), data_offset=start,
                data_bytes=expected_bytes, data_sha256=metadata['sha256'], volume_uuid=metadata['volume_uuid'])


def compose(policy, work, metadata, directory=ARTIFACT, expected_bytes=DATA_BYTES):
    if len(policy) != json.loads(OWNER_POLICY.read_bytes())['policy_bytes']:
        raise ValueError('Unexpected owner policy length')
    seed = (directory / IMAGE_NAME).read_bytes()
    if sha(seed) != metadata['encoded_sha256']:
        raise ValueError('Data seed changed before packing')
    packed = packer()
    size, extents = packed.regions(seed)
    with tempfile.TemporaryDirectory(prefix='data-transport-', dir=work) as tmp:
        raw, encoded = (Path(tmp) / name for name in ('input.raw', 'output.dbr'))
        start = owner_offset()
        with raw.open('xb') as stream:
            stream.write(policy)
            for offset, data in extents:
                stream.seek(start + offset)
                stream.write(data)
            stream.truncate(start + size)
        packed.pack(raw, encoded)
        payload = encoded.read_bytes()
    return payload, verify_transport(payload, policy, seed, metadata, expected_bytes)
