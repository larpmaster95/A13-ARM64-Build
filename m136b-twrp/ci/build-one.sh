#!/usr/bin/env bash
# Run on an x86-64 Linux developer/build machine. No device operations.
set -eo pipefail
if [[ $# != 2 ]]; then echo "Usage: $0 AOSP_ROOT a64|arm64" >&2; exit 2; fi
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(realpath "$1")"
VARIANT="$2"
case "$VARIANT" in
  a64) ARCH=arm ;;
  arm64) ARCH=arm64 ;;
  *) echo 'Expected a64 or arm64' >&2; exit 2 ;;
esac
[[ -f "$ROOT/build/envsetup.sh" && -f "$ROOT/vendor/twrp/config/common.mk" ]] || {
  echo 'Missing synchronized TWRP 12.1 tree' >&2; exit 1; }
for component in m136b_common m136b_a64 m136b_arm64; do
  target="$ROOT/device/samsung/$component"
  if [[ -e "$target" && ! -f "$target/.m136b-r1-ci" ]]; then
    echo "Existing device tree: $target" >&2; exit 1
  fi
  mkdir -p "$target"
  cp -a "$HERE/device/samsung/$component/." "$target/"
  touch "$target/.m136b-r1-ci"
done
PRE="$ROOT/device/samsung/m136b_common/prebuilt"
mkdir -p "$PRE/dtb" "$HERE/results"
# The original compressed kernel is split only for GitHub transport size.
# Reassemble unchanged and compare all prebuilt payload hashes.
cat "$HERE/ci/inputs/kernel.part00" "$HERE/ci/inputs/kernel.part01" > "$PRE/kernel"
cp "$HERE/ci/inputs/stock.dtb" "$PRE/dtb/stock.dtb"
cp "$HERE/ci/inputs/recovery_dtbo.img" "$PRE/recovery_dtbo.img"
cp "$HERE/stock-audit.json" "$PRE/stock.json"
python3 - "$PRE" <<'PY'
import hashlib, json, pathlib, sys
base=pathlib.Path(sys.argv[1])
meta=json.loads((base/'stock.json').read_text())
for kind,path in (('kernel','kernel'),('dtb','dtb/stock.dtb'),('dtbo','recovery_dtbo.img')):
    actual=hashlib.sha256((base/path).read_bytes()).hexdigest()
    if actual!=meta['sha256'][kind]:
        raise SystemExit(f'{kind} SHA256 mismatch: {actual}')
    print(f'{kind}: verified')
PY
cd "$ROOT"
export OUT_DIR="$ROOT/out-m136b-$VARIANT"
export ALLOW_MISSING_DEPENDENCIES=true
export LC_ALL=C
source build/envsetup.sh
lunch "twrp_m136b_${VARIANT}-eng"
m -j"${JOBS:-2}" recoveryimage 2>&1 | tee "$HERE/results/build-$VARIANT.log"
BUILT="$OUT_DIR/target/product/m136b_$VARIANT/recovery.img"
[[ -s "$BUILT" ]] || { echo 'Recovery image missing' >&2; exit 1; }
python3 "$HERE/tools/check_image.py" "$BUILT" "$PRE/stock.json" "$ARCH" | tee "$HERE/results/check-$VARIANT.json"
cp "$BUILT" "$HERE/results/TWRP-M136B-R1-$VARIANT-LAB.img"
sha256sum "$HERE/results/TWRP-M136B-R1-$VARIANT-LAB.img" > "$HERE/results/image-$VARIANT.sha256"
