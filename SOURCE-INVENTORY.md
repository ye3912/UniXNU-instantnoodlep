# Source baseline inventory

Generated: 2026-11-12T15:56:34Z

## Provenance

| Field | Value |
| --- | --- |
| Source directory | `/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta` |
| Snapshot directory | `/home/ye3912/unixnu-work/UniXNU-instantnoodlep-ios16` |
| Source git state | not a git work tree (`git status` -> fatal; verified before the snapshot) |
| Method | `rsync -a` with the exclusions below |
| Files in snapshot | 281 |
| Bytes in snapshot | 21M |
| UniXNU core used for builds | `/home/ye3912/unixnu-work/UniXNU` HEAD 5d6136f0380aae8ffb7094af0d36935eb13d6f11 (branch instantnoodlep) |

## Excluded from the snapshot

| Category | Rule | Observed |
| --- | --- | --- |
| Firmware/Apple cache | `.cache/` | `16K`, not copied |
| Generated build output | `build/`, `out/` | not copied |
| Editor backups | `*.bak-*`, `*.bak` | 57 files, 5389728 bytes not copied |
| Bytecode | `__pycache__/`, `*.pyc` | not copied |
| Local host config | `local.toml` | not copied (example kept) |

The firmware cache symlink target is the board UEFI tree; nothing was dereferenced, so
firmware never entered the snapshot.

## Apple-derived binaries kept on disk, excluded from Git

These are donor-volume hash lists and owner key/policy material. They are build inputs,
not sources; `proprietary-files.txt` records their hashes.

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `drivers/Sm8250Ufs/OwnerKey.bin` | 395 | `6091f2a8506acd636bb4b374edc0f7104123fef41164a6a580e817a19e9d3e8f` |
| `drivers/Sm8250Ufs/OwnerPolicy.bin` | 11870848 | `59726542ab1d67ac13c9fb8efda0a971d3c7e0e23c1c2b9d9d086f88679b82dc` |
| `drivers/Sm8250Ufs/OwnerWrongUuidHeader.bin` | 544 | `eedf454ba19264bd41ab2c49e065753f78fc2652145a15d130437072a2dbcf80` |
| `drivers/Sm8250Ufs/SystemOsHashes.bin` | 6451200 | `e2b7042d7280f93c87743fd0bec00198e12681ad80553e89953e886e42b41114` |

## Submodules and external sources

The source tree has no nested `.git` directories. `feeds.toml` pins the external
Apple references; `proprietary-files.txt` records the firmware inputs kept outside Git.

## Environment

| Tool | Version |
| --- | --- |
| Linux 6.18.33.2-microsoft-standard-WSL2 x86_64 | |
| bash | GNU bash, version 5.3.9(1)-release (x86_64-pc-linux-gnu) |
| python3 | Python 3.14.4 |
| git | git version 2.53.0 |
| clang (toolchain) | clang version 24.0.0git (/var/tmp/unixnu-toolchain-ijwhutum/llvm-project/clang 58c46bae21181fb4240cf964461bea738d96d50e) |

## Reproduce

```sh
bash analysis/ios16-migration/make-source-baseline.sh
bash analysis/ios16-migration/make-git-baseline.sh
```
