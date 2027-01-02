#!/usr/bin/env bash
# Inspect only. No mounting, execution of Android code, or flashing.
set -euo pipefail
name=lineage-16.0-20191017-UNOFFICIAL-treble_arm_avN.img.xz
sum=4ea28993a0b441392017e240ea5006dc821685af3473f10e2b20a5eb6946d094
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=andyyan-gsi/lineage-16.x/$name
for host in downloads.sourceforge.net netix.dl.sourceforge.net phoenixnap.dl.sourceforge.net pilotfiber.dl.sourceforge.net; do
  if curl --proto '=https' --proto-redir '=https' -fsSL --max-time 160 --connect-timeout 12 "https://$host/project/$src" -o "$work/rom.xz" && echo "$sum  $work/rom.xz" | sha256sum -c -; then
    break
  fi
done
echo "$sum  $work/rom.xz" | sha256sum -c -
xz -dc "$work/rom.xz" > "$work/input"
if [[ $(od -An -tx4 -N4 "$work/input" | tr -d ' ') == ed26ff3a ]]; then
  simg2img "$work/input" "$work/system.img"
else
  mv "$work/input" "$work/system.img"
fi
python3 tools/inspect_pie.py "$work/system.img" "$work/lib" report
bash tools/pico.sh "$work/pico.zip"
# The Open GApps 20220215 vending APK failed apksigner for API 28.
release=MindTheGapps-9.0.0-arm-20230922_081043
base=https://github.com/MindTheGapps/9.0.0-arm/releases/download
curl --proto '=https' --proto-redir '=https' --retry 3 -fsSL "$base/$release/$release.zip" -o "$work/mtg.zip"
sha256sum "$work/mtg.zip"
python3 tools/fit.py "$work/system.img" report "$work/pico.zip"
