"""Read-only EXT4 reader for the specific stock A136B images.
Fails closed on unsupported filesystem features/inode formats. No host mounts.
"""
import struct, stat, hashlib, functools

def require(x,msg):
    if not x: raise RuntimeError(msg)
def u16(b,o):return struct.unpack_from('<H',b,o)[0]
def u32(b,o):return struct.unpack_from('<I',b,o)[0]
class Ext4:
    def __init__(self,path):
        self.f=path if hasattr(path,'read') else open(path,'rb'); self.f.seek(0,2); self.length=self.f.tell()
        try:
            s=self.read(1024,1024); require(u16(s,56)==0xef53,'Not EXT4')
            self.bs=1024<<u32(s,24); self.ipg=u32(s,40); self.isz=u16(s,88);self.n=u32(s,0)
            incompat=u32(s,96); ro=u32(s,100)
            require(self.bs==4096 and self.isz==256 and self.ipg>0,'Unsupported EXT4 geometry')
            require(not incompat & ~(0x2|0x40|0x80|0x200),'Unsupported EXT4 incompatible feature: '+hex(incompat))
            require(not ro & ~(0x1|0x2|0x8|0x10|0x20|0x40|0x400),'Unsupported EXT4 read-only feature: '+hex(ro))
            self.blocks=u32(s,4)+(u32(s,0x150)<<32 if incompat&0x80 else 0)
            self.desc=max(32,u16(s,254)) if incompat&0x80 else 32
            require(self.desc in (32,64) and self.blocks*self.bs<=self.length,'Invalid EXT4 size')
        except BaseException:self.f.close();raise
    def __enter__(self):return self
    def __exit__(self,*args):self.f.close()
    def read(self,o,n):
        require(0<=o and 0<=n and o+n<=self.length,'EXT4 read outside image'); self.f.seek(o);b=self.f.read(n);require(len(b)==n,'Short EXT4 read');return b
    def block(self,n):
        require(0<n<self.blocks,'Invalid block address');return self.read(n*self.bs,self.bs)
    @functools.lru_cache(maxsize=4096)
    def inode(self,n):
        require(1<=n<=self.n,'Invalid inode');g,i=divmod(n-1,self.ipg);d=self.read(self.bs+g*self.desc,self.desc);table=u32(d,8)+(u32(d,40)<<32 if self.desc==64 else 0)
        b=self.read(table*self.bs+i*self.isz,self.isz); mode=u16(b,0); flags=u32(b,32);size=u32(b,4)+(u32(b,108)<<32 if stat.S_ISREG(mode) else 0)
        require(not flags & (0x10000000|0x800|0x100000|0x40000000),'Unsupported inode flags')
        return {'id':n,'raw':b,'mode':mode,'uid':u16(b,2)+(u16(b,120)<<16),'gid':u16(b,24)+(u16(b,122)<<16),'links':u16(b,26),'size':size,'flags':flags}
    def extents(self,b,depth=None):
        magic,entries,cap,d=struct.unpack_from('<4H',b);require(magic==0xf30a and d<=5 and entries<=cap and 12+entries*12<=len(b) and (depth is None or depth==d),'Invalid EXT4 extent node')
        for i in range(entries):
            p=12+12*i;logical=u32(b,p)
            if d:
                child=u32(b,p+4)+(u16(b,p+8)<<32);yield from self.extents(self.block(child),d-1)
            else:
                length=u16(b,p+4);unwritten=length>32768;length=length-32768 if unwritten else length
                physical=u32(b,p+8)+(u16(b,p+6)<<32);require(length and physical+length<=self.blocks,'Invalid extent');yield logical,length,physical,unwritten
    def data(self,node):
        b=node['raw'];size=node['size'];mode=node['mode']
        if stat.S_ISLNK(mode) and size<=60 and not node['flags']&0x80000:
            yield b[40:40+size];return
        if not size:return
        if stat.S_ISLNK(mode) and not node['flags']&0x80000:
            require(size<=self.bs,'Unsupported long symlink');yield self.block(u32(b,40))[:size];return
        require(node['flags']&0x80000,'Non-extent inode not supported')
        pos=0
        def zeros(n):
            while n:
                k=min(n,1024*1024);yield bytes(k);n-=k
        for logical,n,physical,unwritten in self.extents(b[40:100]):
            at=logical*self.bs;require(at>=pos,'Overlapping extents');gap=min(size,at)-pos
            if gap>0:yield from zeros(gap);pos+=gap
            if pos>=size:break
            count=min(n*self.bs,size-pos)
            if unwritten:yield from zeros(count)
            else:
                for off in range(0,count,1024*1024):yield self.read(physical*self.bs+off,min(1024*1024,count-off))
            pos+=count
        if pos<size:yield from zeros(size-pos)
    def children(self,n):
        node=self.inode(n);require(stat.S_ISDIR(node['mode']),'Not directory');data=b''.join(self.data(node));out={};pos=0
        while pos<len(data):
            require(pos+8<=len(data),'Truncated directory');ino,rec,nlen,typ=struct.unpack_from('<IHBB',data,pos);require(rec>=8 and rec%4==0 and pos+rec<=len(data) and rec<=self.bs-pos%self.bs and nlen<=rec-8,'Invalid dir entry')
            if ino:
                name=data[pos+8:pos+8+nlen].decode('utf-8');require(name and '/' not in name and '\x00' not in name,'Invalid name')
                if name not in ('.','..'):require(name not in out,'Duplicate name');out[name]=ino
            pos+=rec
        return out
    def lookup(self,path):
        ino=2
        for p in path.strip('/').split('/'):
            if p:ino=self.children(ino)[p]
        return self.inode(ino)
    def xattrs(self,node):
        b=node['raw'];out={};mapping={1:'user.',2:'system.posix_acl_access',3:'system.posix_acl_default',4:'trusted.',6:'security.',7:'system.'}
        def parse(buf,start,base):
            p=start
            while p+4<=len(buf) and u32(buf,p):
                require(p+16<=len(buf),'Truncated xattr');nl,index,off,vi,sz,h=struct.unpack_from('<BBHIII',buf,p);require(not vi and index in mapping and p+16+nl<=len(buf) and base+off+sz<=len(buf),'Unsupported xattr');name=mapping[index]+buf[p+16:p+16+nl].decode('utf-8');require(name not in out,'Duplicate xattr');out[name]=buf[base+off:base+off+sz];p+=(16+nl+3)&~3
        extra=u16(b,128);start=128+extra
        if start+4<=len(b) and u32(b,start)==0xea020000:parse(b,start+4,start+4)
        acl=u32(b,104)+(u16(b,118)<<32)
        if acl:
            x=self.block(acl);require(u32(x,0)==0xea020000 and u32(x,8)==1,'Unsupported external xattr');parse(x,32,0)
        return out
    def info(self,node):
        mode=node['mode'];result={k:node[k] for k in ('mode','uid','gid')};result['xattrs']={k:v.hex() for k,v in self.xattrs(node).items()}
        if stat.S_ISREG(mode):
            h=hashlib.sha256()
            for b in self.data(node):h.update(b)
            result.update(size=node['size'],sha256=h.hexdigest())
        elif stat.S_ISLNK(mode):result['target']=b''.join(self.data(node)).decode('utf-8')
        else:require(stat.S_ISDIR(mode),'Unsupported special inode')
        return result
    def walk(self,root):
        root=self.lookup(root);seen=set()
        def rec(path,n):
            yield path,n
            if stat.S_ISDIR(n['mode']):
                require(n['id'] not in seen,'Directory cycle');seen.add(n['id'])
                for name,i in sorted(self.children(n['id']).items()):yield from rec(path+'/'+name if path else name,self.inode(i))
        yield from rec('',root)
