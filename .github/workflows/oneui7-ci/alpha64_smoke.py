import pathlib, tempfile, subprocess
from alpha64_sign import ROOT, rp, avb, descriptors, index, carrier, require, u32
with tempfile.TemporaryDirectory(prefix='alpha64-sign-smoke-',dir=ROOT) as tmp:
    p=pathlib.Path(tmp); key=p/'key.pem'; image=p/'test.img'; image.write_bytes(b'test'*262144)
    subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:4096','-out',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    meta=p/'test.meta'; sign=['--algorithm','SHA256_RSA4096','--key',rp(key),'--flags','0']
    avb('add_hashtree_footer','--image',rp(image),'--partition_name','test','--partition_size','8388608','--hash_algorithm','sha256','--block_size','4096','--do_not_generate_fec','--output_vbmeta_image',rp(meta),*sign)
    avb('verify_image','--image',rp(image),'--key',rp(key))
    ds=descriptors(meta.read_bytes()); c=p/'carrier'; c.write_bytes(carrier(ds)); out=p/'vbmeta.img'
    avb('make_vbmeta_image','--output',rp(out),'--include_descriptors_from_image',rp(c),*sign,'--rollback_index','0','--rollback_index_location','0')
    require(index(descriptors(out.read_bytes()))==index(ds) and u32(out.read_bytes(),120)==0,'Signing smoke test failed')
print('AVB signing tool smoke test passed.',flush=True)
