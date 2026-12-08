#!/usr/bin/env bash
set -euo pipefail
# Pin the userspace tool pair; do not mix distribution fsck with newer mkfs.
version=v1.8.10
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sudo apt-get install -y build-essential autoconf automake libtool pkg-config liblz4-dev uuid-dev libselinux1-dev zlib1g-dev
 git clone --depth 1 --branch "$version" https://github.com/erofs/erofs-utils.git "$work/src"
cd "$work/src"
echo "EROFS source commit: $(git rev-parse HEAD)"
autoreconf -fi
./configure --prefix=/usr/local --enable-lz4
make -j"$(nproc)"
sudo make install
sudo ldconfig
sudo sh -c 'command -v mkfs.erofs; command -v fsck.erofs; mkfs.erofs -V; fsck.erofs -V'
for tool in mkfs.erofs fsck.erofs; do
    path=$(sudo sh -c "command -v $tool")
    case "$path" in /usr/local/*) ;; *) echo "Wrong $tool: $path" >&2; exit 1;; esac
    sudo "$path" -V 2>&1 | grep -F '1.8.10'
done
