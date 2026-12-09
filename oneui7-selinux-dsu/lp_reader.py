#!/usr/bin/env python3
"""Read-only Samsung firmware ODM extractor. Python 3.9+; external lz4.exe (no pip packages).
Reads ZIP -> AP TAR -> LZ4 -> Android sparse/raw super -> ODM extents.
No full intermediate files. Format reference: AOSP liblp metadata_format.h.
"""
import argparse
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import threading
import shutil
import sys
import tarfile
import time
import zipfile

CHUNK = 4 * 1024 * 1024
SECTOR = 512


def log(message):
    print(message, flush=True)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise EOFError(f'Truncated input: needed {n} bytes, got {len(data)}')
    return data


def pieces(f, n):
    while n:
        data = exact(f, min(n, CHUNK))
        n -= len(data)
        yield data


class Stream(io.RawIOBase):
    """Adapt a byte iterator to a buffered, forward-only reader."""
    def __init__(self, chunks):
        super().__init__()
        self.chunks = iter(chunks)
        self.pending = memoryview(b'')

    def readable(self):
        return True

    def readinto(self, buf):
        while not self.pending:
            try:
                self.pending = memoryview(next(self.chunks))
            except StopIteration:
                return 0
        n = min(len(buf), len(self.pending))
        buf[:n] = self.pending[:n]
        self.pending = self.pending[n:]
        return n


def buffered(chunks):
    return io.BufferedReader(Stream(chunks), buffer_size=1024 * 1024)


def decompress(f, compressed, executable):
    if not compressed:
        while True:
            data = f.read(CHUNK)
            if not data:
                break
            yield data
        return
    require(executable is not None, 'Provide lz4.exe next to this script or use --lz4 PATH')
    log(f'LZ4 executable: {executable}')
    # Pipe both directions concurrently, avoiding multi-GB intermediate files.
    # stderr is inherited so the CLI can report errors directly.
    proc = subprocess.Popen([str(executable), '-d', '-c', '-'],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    failures = []
    stopping = threading.Event()

    def feed():
        try:
            with proc.stdin as pipe:
                while not stopping.is_set():
                    data = f.read(CHUNK)
                    if not data:
                        break
                    view = memoryview(data)
                    while view and not stopping.is_set():
                        n = pipe.write(view)
                        if not n:
                            raise BrokenPipeError('LZ4 stdin closed')
                        view = view[n:]
        except BrokenPipeError:
            pass  # Expected when ODM is extracted before end of super.
        except Exception as exc:
            if not stopping.is_set():
                failures.append(exc)
                try:
                    proc.kill()
                except OSError:
                    pass

    worker = threading.Thread(target=feed, name='lz4-input', daemon=True)
    worker.start()
    try:
        while True:
            data = proc.stdout.read(CHUNK)
            if not data:
                break
            yield data
        code = proc.wait()
        worker.join()
        if failures:
            raise RuntimeError(f'Firmware input read failed: {failures[0]}')
        require(code == 0, f'lz4.exe exited with code {code}')
    finally:
        # Extraction intentionally stops after the last ODM extent, rather
        # than decompressing the rest of super. Always release the child.
        stopping.set()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        proc.stdout.close()
        worker.join()


def expand_sparse(f):
    head = exact(f, 4)
    if head != b'\x3a\xff\x26\xed':
        log('Super format: raw')
        yield head
        while True:
            data = f.read(CHUNK)
            if not data:
                return
            yield data
    else:
        major, minor, fh, ch, block, blocks, chunks, crc = struct.unpack('<4H4I', exact(f, 24))
        require(major == 1 and fh >= 28 and ch >= 12 and 0 < block <= CHUNK and block % 4 == 0,
                'Unsupported Android sparse header')
        exact(f, fh - 28)
        log(f'Super format: Android sparse, expanded size {blocks * block / 1024**3:.2f} GiB')
        seen = 0
        for _ in range(chunks):
            kind, reserved, count, total = struct.unpack('<HHII', exact(f, 12))
            exact(f, ch - 12)
            size = count * block
            require(seen + count <= blocks, 'Sparse chunk exceeds declared size')
            seen += count
            if kind == 0xCAC1:
                require(total == ch + size, 'Invalid raw chunk size')
                yield from pieces(f, size)
            elif kind in (0xCAC2, 0xCAC3):
                require(total == ch + (4 if kind == 0xCAC2 else 0), 'Invalid fill/skip chunk')
                pattern = exact(f, 4) if kind == 0xCAC2 else b'\0' * 4
                buf = pattern * (CHUNK // 4)
                while size:
                    n = min(size, CHUNK)
                    yield buf[:n]
                    size -= n
            elif kind == 0xCAC4:
                require(count == 0 and total == ch + 4, 'Invalid sparse CRC chunk')
                exact(f, 4)
            else:
                raise ValueError(f'Unknown sparse chunk {kind:#x}')
        require(seen == blocks, 'Sparse block count mismatch')


def checksum_ok(data, offset):
    return hashlib.sha256(data[:offset] + bytes(32) + data[offset+32:]).digest() == data[offset:offset+32]


def parse_metadata(raw, name):
    first = exact(raw, 12288)
    geometry = None
    for offset in (4096, 8192):
        g = first[offset:offset+4096]
        magic, n = struct.unpack_from('<II', g)
        if magic == 0x616C4467 and 52 <= n <= 4096 and checksum_ok(g[:n], 8):
            geometry = g
            break
    require(geometry is not None, 'No valid super geometry found')
    max_size, slots, logical_block = struct.unpack_from('<III', geometry, 40)
    require(128 <= max_size <= 4*1024*1024 and max_size % 512 == 0 and 1 <= slots <= 4,
            'Unsupported metadata geometry')
    log(f'LP geometry: {slots} metadata slots, {max_size} bytes per slot')
    metadata = exact(raw, max_size * slots * 2)
    position = len(first) + len(metadata)
    for offset in (0, max_size*slots):
        m = metadata[offset:offset+max_size]
        magic, major, minor, hs = struct.unpack_from('<IHHI', m)
        if magic != 0x414C5030 or major != 10 or minor > 2 or not 128 <= hs <= max_size:
            continue
        ts, = struct.unpack_from('<I', m, 44)
        if hs+ts > max_size or not checksum_ok(m[:hs], 12):
            continue
        tables = m[hs:hs+ts]
        if hashlib.sha256(tables).digest() != m[48:80]:
            continue
        break
    else:
        raise ValueError('No valid primary or backup slot-0 LP metadata')

    def table(at, minimum):
        off, count, size = struct.unpack_from('<III', m, at)
        require(size >= minimum and off + count*size <= len(tables), 'Invalid LP table')
        return [tables[off+i*size:off+(i+1)*size] for i in range(count)]

    partitions = table(80, 52)
    extents = table(92, 24)
    devices = table(116, 64)
    require(len(devices) == 1, 'Multi-device super is not supported')
    device_size, = struct.unpack_from('<Q', devices[0], 16)
    first_sector, = struct.unpack_from('<Q', devices[0])
    require(device_size >= position and device_size % SECTOR == 0, 'Invalid super device size')
    if hasattr(raw, 'length'):
        require(device_size == raw.length, 'LP device size does not match expanded super')
    names = [p[:36].split(b'\0', 1)[0].decode('ascii') for p in partitions]
    log('Logical partitions: ' + ', '.join(names))
    require(name in names, f'Partition {name!r} not found')
    p = partitions[names.index(name)]
    attrs, start, count, group = struct.unpack_from('<IIII', p, 36)
    require(count > 0 and start+count <= len(extents), 'Invalid partition extents')
    logical = 0
    ranges = []
    for e in extents[start:start+count]:
        sectors, kind, sector, source = struct.unpack_from('<QIQI', e)
        length = sectors * SECTOR
        require(length > 0, 'Empty partition extent')
        if kind == 0:
            physical = sector * SECTOR
            require(source == 0 and sector >= first_sector and physical >= position and physical+length <= device_size,
                    'Unsupported or out-of-bounds physical extent')
            ranges.append((physical, logical, length))
        elif kind == 1:
            require(sector == 0 and source == 0, 'Invalid zero extent')
        else:
            raise ValueError('Unknown LP extent type')
        logical += length
    require(0 < logical <= device_size, 'Partition size exceeds super device capacity')
    physical_ranges = sorted((p, p+n) for p, _, n in ranges)
    require(all(a[1] <= b[0] for a,b in zip(physical_ranges, physical_ranges[1:])),
            'Overlapping physical partition extents')
    log(f'{name}: {logical:,} bytes, {count} extent(s)')
    return position, logical, sorted(ranges)


def extract(raw, out, name):
    position, length, ranges = parse_metadata(raw, name)
    start = time.monotonic()
    last = start
    with out.open('xb+') as dest:
        dest.truncate(length)
        for physical, logical, size in ranges:
            require(physical >= position, 'Overlapping or backwards extents')
            while position < physical:
                n = min(CHUNK, physical-position)
                exact(raw, n)
                position += n
                now = time.monotonic()
                if now-last >= 3:
                    log(f'Locating ODM: {position/physical*100:.1f}% | {position/1024**3:.2f}/{physical/1024**3:.2f} GiB logical super scanned')
                    last = now
            dest.seek(logical)
            for data in pieces(raw, size):
                dest.write(data)
                position += len(data)
        dest.seek(0)
        h = hashlib.sha256()
        while True:
            data = dest.read(CHUNK)
            if not data:
                break
            h.update(data)
    return length, h.hexdigest()


def from_ap(ap, out, name, executable):
    with tarfile.open(fileobj=ap, mode='r|*') as tar:
        for member in tar:
            if member.isfile() and Path(member.name).name.lower() in ('super.img.lz4', 'super.img'):
                log(f'Found {member.name} ({member.size/1024**3:.2f} GiB in AP)')
                with tar.extractfile(member) as src:
                    chunks = decompress(src, member.name.lower().endswith('.lz4'), executable)
                    try:
                        with buffered(chunks) as decoded:
                            with buffered(expand_sparse(decoded)) as raw:
                                return extract(raw, out, name)
                    finally:
                        chunks.close()
    raise ValueError('super.img.lz4 / super.img not found in AP archive')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('firmware', type=Path, nargs='?', help='Samsung firmware ZIP or AP TAR/ TAR.MD5')
    p.add_argument('-o', '--output', type=Path, default=Path('odm.img'))
    p.add_argument('--partition', choices=['odm','odm_a','odm_b'], default='odm')
    p.add_argument('--ap', help='Exact AP filename inside ZIP, if multiple exist')
    p.add_argument('--lz4', type=Path, help='Path to your lz4.exe')
    a = p.parse_args()
    exe = a.lz4
    if exe is None:
        local = Path(__file__).resolve().parent / 'lz4.exe'
        if local.is_file():
            exe = local
        elif shutil.which('lz4.exe') or shutil.which('lz4'):
            exe = Path(shutil.which('lz4.exe') or shutil.which('lz4'))
    if exe is not None:
        require(exe.is_file(), f'LZ4 executable not found: {exe}')
        exe = exe.resolve()
    if a.firmware is None:
        a.firmware = Path(input('Drag firmware ZIP here and press Enter: ').strip().strip('"'))
    require(a.firmware.is_file(), 'Firmware file does not exist')
    require(not a.output.exists(), f'Output already exists: {a.output}')
    temp = a.output.with_name(a.output.name + '.partial')
    require(not temp.exists(), f'Remove or rename existing partial file: {temp}')
    try:
        log(f'Input: {a.firmware}')
        if zipfile.is_zipfile(a.firmware):
            with zipfile.ZipFile(a.firmware) as z:
                aps = [i for i in z.infolist() if not i.is_dir() and Path(i.filename).name.upper().startswith('AP_') and i.filename.lower().endswith(('.tar', '.tar.md5'))]
                if a.ap:
                    aps = [i for i in aps if i.filename == a.ap or Path(i.filename).name == a.ap]
                require(len(aps) == 1, 'Expected exactly one AP archive; candidates: ' + ', '.join(i.filename for i in aps))
                log('Found AP: ' + aps[0].filename)
                with z.open(aps[0]) as ap:
                    length, digest = from_ap(ap, temp, a.partition, exe)
        else:
            with a.firmware.open('rb') as ap:
                length, digest = from_ap(ap, temp, a.partition, exe)
        temp.rename(a.output)
        log(f'DONE: {a.output.resolve()} ({length:,} bytes)')
        log('SHA-256: ' + digest)
        log('Read-only extraction completed; no firmware or device changes. Only the needed super region was read.')
    finally:
        if temp.exists():
            temp.unlink()


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        log(f'ERROR: {e}')
        sys.exit(1)
