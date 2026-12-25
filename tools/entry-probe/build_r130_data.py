"""Qualify the larger native 20H392 APFS seed before packaging any kernel."""
from pathlib import Path

from apfs_seed_slots import inspect_slots
import build_r127_data as previous

ARTIFACT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-21/r130-data-seed')
DATA_BYTES = 768 * 1024**2
IMAGE_NAME = previous.IMAGE_NAME


def data_slots(seed):
    size, extents = previous.packer().regions(seed)

    def read(start, length):
        result = bytearray(length)
        for offset, extent in extents:
            if offset >= start + length:
                break
            lo, hi = max(start, offset), min(start + length, offset + len(extent))
            if lo < hi:
                result[lo - start:hi - start] = extent[lo - offset:hi - offset]
        return bytes(result)

    return inspect_slots(read, size)


def require_second_slot(slots):
    if (slots['max_volumes'], slots['occupied_volumes'], slots['free_volume_slots']) != (2, 1, 1):
        raise ValueError('The protected formatter requires a second free APFS volume slot')


def qualify():
    old = data_slots((previous.ARTIFACT / previous.IMAGE_NAME).read_bytes())
    assert (old['max_volumes'], old['occupied_volumes'], old['free_volume_slots']) == (1, 1, 0)
    try:
        require_second_slot(old)
    except ValueError:
        pass
    else:
        raise ValueError('The old one-slot seed was accepted')
    metadata = previous.qualify(ARTIFACT, DATA_BYTES)
    actual = data_slots((ARTIFACT / IMAGE_NAME).read_bytes())
    require_second_slot(actual)
    if actual != metadata['apfs_slots'] or metadata['slot_proof'] != {
        'volumes_before': 1, 'volumes_after': 2, 'apple_add_volume_passed': True,
    }:
        raise ValueError('The fixture differs from the measured macOS seed')
    return metadata


def compose(policy, work, metadata):
    return previous.compose(policy, work, metadata, ARTIFACT, DATA_BYTES)


def verify_transport(payload, policy, seed, metadata):
    return previous.verify_transport(payload, policy, seed, metadata, DATA_BYTES)
