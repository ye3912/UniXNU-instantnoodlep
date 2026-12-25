#!/usr/bin/env bash
set -euo pipefail
# Clones all pinned upstream UniXNU / UEFI / QcomBaseband repositories into a workspace directory
# and applies the instantnoodlep iOS 16.7.16 (20H392) patches.
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WS="${1:-$(dirname "$HERE")}"
mkdir -p "$WS"

clone_pin() {
  local url="$1" dir="$2" sha="$3"
  if [[ ! -d "$dir/.git" ]]; then
    git clone --recursive "$url" "$dir"
  fi
  git -C "$dir" checkout "$sha"
  git -C "$dir" submodule update --init --recursive
}

echo "[1/4] Cloning UniXNU (066c8d8315f8)..."
clone_pin "https://github.com/UniXNU/UniXNU.git" "$WS/UniXNU" "066c8d8315f83749d28bcae2faf3595718646be5"
git -C "$WS/UniXNU" apply --check "$HERE/patches/unixnu/0001-ios16-20H392-profile-and-prelink.patch" \
  && git -C "$WS/UniXNU" apply "$HERE/patches/unixnu/0001-ios16-20H392-profile-and-prelink.patch"

echo "[2/4] Applying XnuPrelink native page-alignment patch..."
if [[ -d "$WS/UniXNU/kits/XnuPrelink/.git" ]]; then
  git -C "$WS/UniXNU/kits/XnuPrelink" apply --check "$HERE/patches/xnu-prelink/0001-emit-align-metadata-to-native-page-size.patch" \
    && git -C "$WS/UniXNU/kits/XnuPrelink" apply "$HERE/patches/xnu-prelink/0001-emit-align-metadata-to-native-page-size.patch"
fi

echo "[3/4] Cloning QcomBaseband (22109ca67af7) and UniXNU-sm8250-common..."
clone_pin "https://github.com/UniXNU/QcomBaseband.git" "$WS/QcomBaseband" "22109ca67af785d751fa671517085ed6903aa885"
clone_pin "https://github.com/ye3912/UniXNU-sm8250-common.git" "$WS/UniXNU-sm8250-common" "main"

echo "[4/4] Cloning uefi-instantnoodlep..."
clone_pin "https://github.com/ye3912/uefi-instantnoodlep.git" "$WS/uefi-instantnoodlep" "main"
echo "Bootstrap complete! Run:"
echo "  $WS/uefi-instantnoodlep/scripts/setup-mu-silicium.sh $WS/Mu-Silicium"
echo "  $HERE/scripts/test-volte-rtp.sh"
echo "  $HERE/scripts/package.sh --dry-run"
