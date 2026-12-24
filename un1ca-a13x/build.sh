#!/bin/bash
set -e
port="$GITHUB_WORKSPACE/un1ca-a13x"
cd "$GITHUB_WORKSPACE/rom"
git config user.name "A13 CI"
git config user.email "actions@users.noreply.github.com"
python3 "$port/port.py" --source . --out ../profile
git apply ../profile/a13x.patch
# Public A13 5G family TAC, override with the model-specific eight digits only.
tac=${A136B_TAC:-35001518}
[[ "$tac" =~ ^[0-9]{8}$ ]] || exit 2
sed -i "s|SM-A136B/XSG/LOCAL|SM-A136B/XSG/$tac|" target/a13x/config.sh
mkdir -p security
umask 077
openssl req -x509 -newkey rsa:4096 -nodes -days 365 -subj '/CN=A13 experimental build/' \
    -keyout ../temp.pem -out security/unica_platform.x509.pem 2>/dev/null
openssl pkcs8 -topk8 -inform PEM -outform DER -in ../temp.pem -nocrypt -out security/unica_platform.pk8
rm ../temp.pem
umask 022
source ./buildenv.sh a13x
./scripts/build_dependencies.sh
./scripts/download_fw.sh
./scripts/extract_fw.sh
stock="$FW_DIR/SM-A136B_XSG"
python3 "$port/stock.py" "$stock" "$SRC_DIR"
source ./buildenv.sh a13x
./scripts/make_rom.sh
shopt -s nullglob
files=("$OUT_DIR"/*-target_files.zip)
[[ ${#files[@]} == 1 ]] || exit 3
python3 "$port/package.py" "${files[0]}" "$GITHUB_WORKSPACE/dist"
cd "$GITHUB_WORKSPACE/dist"
sha256sum -- * > ../SHA256SUMS
mv ../SHA256SUMS .
sha256sum --check SHA256SUMS
