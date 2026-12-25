"""Qualify the native 1.5 GiB RAM Data seed for 20H392."""
from pathlib import Path

from build_r130_data import ARTIFACT as SMALL_ARTIFACT, data_slots
import build_r127_data as base


ARTIFACT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-27/r183-data-seed')
DATA_BYTES = 1536 * 1024**2
IMAGE_NAME = base.IMAGE_NAME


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
    return metadata


def package_transport(work, binding):
    policy = base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
    if base.sha(policy) != binding['owner_policy_sha256']:
        raise ValueError('OwnerPolicy differs from the verified boot binding')
    return base.compose(policy, work, qualify(), ARTIFACT, DATA_BYTES)


def verify_transport(payload, policy, seed, metadata):
    return base.verify_transport(payload, policy, seed, metadata, DATA_BYTES)
