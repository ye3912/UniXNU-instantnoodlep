#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
g++ -std=c++17 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$HERE/drivers/QcomBasebandVolte/test_volte_rtp.cpp" -o /tmp/test_volte_rtp
/tmp/test_volte_rtp
rm -f /tmp/test_volte_rtp
