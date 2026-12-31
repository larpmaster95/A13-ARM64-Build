#!/usr/bin/env bash
# Build experimental recovery artifacts on a developer workstation; never flash.
set -eo pipefail
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 /path/to/twrp-source /path/to/stock.zip [a64|arm64|both]" >&2; exit 2
fi
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(realpath "$1")"
STOCK="$(realpath "$2")"
MODE="${3:-both}"
case "$MODE" in a64|arm64|both) ;; *) echo "Invalid build variant" >&2; exit 2;; esac
[[ -f "$ROOT/build/envsetup.sh" && -f "$ROOT/vendor/twrp/config/common.mk" ]] || {
  echo "The TWRP 12.1 AOSP source tree must already be synchronized." >&2; exit 1; }
PYTHON="${PYTHON:-python3}"
for component in m136b_common m136b_a64 m136b_arm64; do
  dest="$ROOT/device/samsung/$component"
  if [[ -e "$dest" && ! -f "$dest/.m136b-r1-generated" ]]; then
    echo "Refusing to overwrite an existing tree: $dest" >&2; exit 1
  fi
  mkdir -p "$dest"
  cp -a "$HERE/device/samsung/$component/." "$dest/"
  touch "$dest/.m136b-r1-generated"
done
"$PYTHON" "$HERE/tools/stock_image.py" "$STOCK" "$ROOT/device/samsung/m136b_common/prebuilt"
mkdir -p "$HERE/results"
build_one() (
  variant="$1"; arch=arm; [[ "$variant" != arm64 ]] || arch=arm64
  cd "$ROOT"
  # Isolate the two build outputs and avoid cross-architecture object reuse.
  export OUT_DIR="$ROOT/out-m136b-$variant"
  export ALLOW_MISSING_DEPENDENCIES=true
  export LC_ALL=C
  source build/envsetup.sh
  lunch "twrp_m136b_${variant}-eng"
  m -j"${JOBS:-4}" recoveryimage 2>&1 | tee "$HERE/results/build-$variant.log"
  built="$OUT_DIR/target/product/m136b_$variant/recovery.img"
  [[ -s "$built" ]] || { echo "No recovery image generated" >&2; exit 1; }
  "$PYTHON" "$HERE/tools/check_image.py" "$built" "$ROOT/device/samsung/m136b_common/prebuilt/stock.json" "$arch" | tee "$HERE/results/check-$variant.json"
  cp "$built" "$HERE/results/TWRP-M136B-R1-${variant}-LAB.img"
)
if [[ "$MODE" == both || "$MODE" == a64 ]]; then build_one a64; fi
if [[ "$MODE" == both || "$MODE" == arm64 ]]; then build_one arm64; fi
echo "Local lab build(s) and structural reports: $HERE/results"
echo "Not device-tested or Samsung-authorized images."
