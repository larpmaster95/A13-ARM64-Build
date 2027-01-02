"""Check the expanded length, even for Android sparse images."""
from pathlib import Path
from struct import unpack_from
import sys

LIMIT=0x4c800000
def expanded(path):
    with path.open('rb') as f:
        h=f.read(2048)
    if len(h)<28:
        raise ValueError('Truncated image')
    if h[:4]==b'\x3a\xff\x26\xed':
        block,count=unpack_from('<II',h,12)
        if not block or not count:
            raise ValueError('Invalid sparse length')
        return block*count
    if h[1080:1082]!=b'\x53\xef':
        raise ValueError('Expected ext4 or sparse image')
    return path.stat().st_size
if __name__=='__main__':
    size=expanded(Path(sys.argv[1]))
    print('Expanded bytes',size,'limit',LIMIT)
    if size>LIMIT:
        sys.exit('Exceeds stock system partition')
