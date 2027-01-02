#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=opengapps/arm/20220215/open_gapps-arm-9.0-pico-20220215.zip
for host in downloads.sourceforge.net netix.dl.sourceforge.net phoenixnap.dl.sourceforge.net pilotfiber.dl.sourceforge.net; do
    if curl --proto '=https' --proto-redir '=https' -fsSL --max-time 120 --connect-timeout 12 "https://$host/project/$src" -o "$work/pico.zip" && python3 tools/pico.py "$work/pico.zip" pico.json play-budget.json; then
        if [[ -n "${1:-}" ]]; then cp "$work/pico.zip" "$1"; fi
        exit 0
    fi
done
exit 1
