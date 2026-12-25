#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WS="$(dirname "$HERE")"
UNIXNU_ROOT="${UNIXNU_ROOT:-$WS/UniXNU}"
DRY_RUN=0
CHECK_ONLY=0
STAGE="build"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    --unixnu) UNIXNU_ROOT="$2"; shift 2 ;;
    --stage) STAGE="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run] [--check] [--unixnu <path>] [--stage build|package|efi|verify|all]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

export IN2020_QCOM_BASEBAND_DIR="${IN2020_QCOM_BASEBAND_DIR:-$WS/QcomBaseband/baseband}"
export UNIXNU_SCRIPTS_DIR="${UNIXNU_SCRIPTS_DIR:-$UNIXNU_ROOT/scripts}"
export IN2020_AUDIO_HAL_DIR="${IN2020_AUDIO_HAL_DIR:-$HERE/.cache/firmware/audio-hal}"
export IN2020_BT_USERSPACE_DIR="${IN2020_BT_USERSPACE_DIR:-$HERE/.cache/firmware/bt-userspace}"
export IN2020_CC_COMPAT_DIR="${IN2020_CC_COMPAT_DIR:-$HERE/.cache/firmware/commcenter-compat}"
export IN2020_DATA_SEED_DIR="${IN2020_DATA_SEED_DIR:-$HERE/.cache/firmware/data-seed}"
export IN2020_APP_CRYPTEX_DMG="${IN2020_APP_CRYPTEX_DMG:-$HERE/.cache/ipsw/20H392/087-86715-047.dmg}"
export IN2020_APP_TC_PATH="${IN2020_APP_TC_PATH:-$HERE/.cache/ipsw/20H392/087-86715-047.dmg.trustcache}"

if [[ "$CHECK_ONLY" -eq 1 || "$DRY_RUN" -eq 1 ]]; then
  echo "Board:       instantnoodlep (OnePlus 8 Pro / IN2020, SM8250)"
  echo "OS profile:  ios-16.7.16-20H392 (arm64, 4 KiB pages)"
  echo "UniXNU root: $UNIXNU_ROOT"
  echo "QcomBB dir:  $IN2020_QCOM_BASEBAND_DIR"
  echo "Data seed:   $IN2020_DATA_SEED_DIR"
  echo "AppCryptex:  $IN2020_APP_CRYPTEX_DMG"
  python3 -m py_compile "$HERE/tools/entry-probe/in2020_final_r400.py"
  echo "Syntax check OK."
  exit 0
fi

R400="$HERE/tools/entry-probe/in2020_final_r400.py"
if [[ "$STAGE" == "all" ]]; then
  python3 "$R400" build
  python3 "$R400" package
  python3 "$R400" efi
  python3 "$R400" verify
else
  python3 "$R400" "$STAGE"
fi
