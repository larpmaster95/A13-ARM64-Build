#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,hashlib,json,os,pathlib,re,shutil,subprocess,tempfile,urllib.request
import xml.etree.ElementTree as ET
P=pathlib.Path
LOCK={
    "buildenv.sh": "7dbf8661e8225e7217f0149d3bc21b3eeb1adbf2f04454a6321c84826eea456e",
    "scripts/internal/gen_config_file.sh": "805e89b5f3e0a7a2d2cc620bd5ac54d36ae58bf3dccc29629f74433095ac2cec",
    "scripts/make_rom.sh": "8b53a94a753e553792e8949e07af5de12010f25d225ef545133ab8d1a8eea7f7",
    "scripts/internal/create_work_dir.sh": "cc9cfc27120622f88c5aa7b3915a7669e4d2c62a085f35a53003d8d60809077a",
    "unica/configs/essi.sh": "bf6b617bf9ddd1f5a8ee983320761183ae8fdc0d8b345e79ed9bbac656bc01da",
    "unica/configs/qssi.sh": "e2588ceea31aa5f3a055a51fcae5d44324146fe33d6d25e8270740859da080e8",
    "unica/configs/version.sh": "b15fef3bafab36e6360a9b74edc4e40faf3908c7ab3f31c73ff171c035738c93",
    "unica/patches/vndk/customize.sh": "1e4f675eb41ba99533dd60287a8b665af041152b3e5b2ab57c680e6d27a2f0dd",
    "unica/patches/legacy/customize.sh": "91e1978e0c44241373294c0e75df2da5eed7df4f0fbfc34c63e79902ee10267f",
    "scripts/utils/common_utils.sh": "13444da96e66506de35ffd167730fbd725d8d5570ba9116ea810d56ca04767cc",
    "scripts/utils/log_utils.sh": "882534e186a546a0467c8a4c01649150bd9f423f7b65e099791e5bda2b75817c",
    "unica/patches/vintf/customize.sh": "43bc02c575ad358ac013202b5799766a7d0971fb3b2770df03d30d680c02c676",
    "unica/patches/camera/customize.sh": "0ce34480cd53b2e7041161e96ae5f361f6325a21a6e36a4378bbd232ed5c07eb",
    "unica/patches/dvfs/customize.sh": "24e81cda3b534610290e8ff0388a2e2da5fde37862c82b2ec732497d1c180704"
}
BASE='https://raw.githubusercontent.com/salvogiangri/UN1CA/0c2ea1d61ddc78ae8e6900787f9f9e7269b7b439/'
GROUP=6773800960
CONFIG="""# SM-A136B engineering profile, offline target only
TARGET_NAME="Galaxy A13 5G"
TARGET_CODENAME=a13x
TARGET_ASSERT_MODEL=("SM-A136B")
TARGET_PLATFORM=mt6833
TARGET_FIRMWARE="SM-A136B/XSG/LOCAL"
TARGET_EXTRA_FIRMWARES=()
TARGET_PLATFORM_SDK_VERSION=34
TARGET_PRODUCT_SHIPPING_API_LEVEL=30
TARGET_BOARD_API_LEVEL=31
TARGET_BOOT_PARTITION_SIZE=33554432
TARGET_USE_DYNAMIC_PARTITIONS=true
TARGET_SUPER_PARTITION_SIZE=6777995264
TARGET_SUPER_GROUP_NAME=main
TARGET_MAIN_SIZE=6773800960
TARGET_OS_SINGLE_SYSTEM_IMAGE=essi
TARGET_OS_BUILD_SYSTEM_EXT_PARTITION=true
TARGET_OS_FILE_SYSTEM_TYPE=ext4
TARGET_KEEP_ORIGINAL_SIGN=true
TARGET_DISABLE_AVB_SIGNING=false
TARGET_INCLUDE_PATCHED_VBMETA=false
TARGET_LCD_CONFIG_HFR_DEFAULT_REFRESH_RATE=60
TARGET_LCD_CONFIG_HFR_MODE=1
TARGET_LCD_CONFIG_HFR_SUPPORTED_REFRESH_RATE=60,90
TARGET_LCD_CONFIG_COLOR_WEAKNESS_SOLUTION=0
TARGET_LCD_CONFIG_CONTROL_AUTO_BRIGHTNESS=0
TARGET_COMMON_CONFIG_MDNIE_MODE=0
TARGET_FINGERPRINT_CONFIG_SENSOR=none
TARGET_DVFSAPP_CONFIG_DVFS_POLICY_FILENAME=none
TARGET_DVFSAPP_CONFIG_SSRM_POLICY_FILENAME=none
TARGET_RIL_SIM_CONFIG_MULTISIM_TRAYCOUNT=1
"""
def read_checked(root,name):
    if root:
        path=root/name
        if not path.resolve().is_relative_to(root.resolve()): raise ValueError('Escaped source path')
        data=path.read_bytes()
    else:
        with urllib.request.urlopen(BASE+name,timeout=45) as stream:data=stream.read(2**20)
    if hashlib.sha256(data).hexdigest()!=LOCK[name]:raise ValueError('Upstream mismatch '+name)
    return data

def copy_xml(src,dest,tag=None):
    if not src.is_file() or src.is_symlink() or src.stat().st_size>8*1024*1024:raise ValueError('Invalid '+src.name)
    raw=src.read_bytes()
    if b'<!DOCTYPE' in raw.upper():raise ValueError('Unsafe XML')
    root=ET.fromstring(raw)
    if tag and (root.tag!=tag or root.get('type')!='framework'):raise ValueError('Wrong VINTF document')
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_bytes(raw)

def import_stock(stock,target):
    def file(rel):
        p=stock/rel
        if not p.resolve().is_relative_to(stock.resolve()):raise ValueError('Escaped stock path')
        return p
    props={}
    for line in file('vendor/build.prop').read_text().splitlines():
        k,sep,v=line.partition('=')
        if sep:props[k.strip()]=v.strip()
    if (props.get('ro.product.vendor.device')!='a13x' or
        props.get('ro.product.vendor.model')!='SM-A136B' or
        props.get('ro.vndk.version')!='31' or
        props.get('ro.vendor.build.version.sdk')!='31'):
        raise ValueError('Expected SM-A136B a13x SDK/VNDK 31 vendor')
    system='system/system/' if file('system/system/etc').is_dir() else 'system/'
    copy_xml(file(system+'etc/vintf/compatibility_matrix.device.xml'),
             target/'vintf/compatibility_matrix.device.xml','compatibility-matrix')
    copy_xml(file(system+'cameradata/camera-feature.xml'),target/'camera/camera-feature.xml')
    for rel in ['singletake/service-feature.xml','aremoji-feature.xml']:
        src=file(system+'cameradata/'+rel)
        if src.is_file():copy_xml(src,target/'camera'/rel)
    policies=file('policies.json')
    if not policies.exists():
        return 'stock XML staged, DVFS and SSRM pending'
    data=json.loads(policies.read_text())
    config=target/'config.sh'
    text=config.read_text()
    for key in ('dvfs','ssrm'):
        name=data[key]
        if not re.fullmatch('[a-z][a-z0-9_]{0,100}',name) or name in ('none','siop_model'):
            raise ValueError('Invalid policy name')
        text=text.replace('CONFIG_'+key.upper()+'_POLICY_FILENAME=none',
                          'CONFIG_'+key.upper()+'_POLICY_FILENAME='+name)
    for name in (data['dvfs'],'siop_model'):
        copy_xml(file('dvfs/'+name+'.xml'),target/'dvfs'/(name+'.xml'))
    config.write_text(text)
    return 'stock XML and policy inputs staged, runtime match unverified'

def capacity(images):
    sizes={}
    for name in ('system','system_ext','product','vendor','odm'):
        p=images/(name+'.img')
        if not p.is_file() or p.is_symlink():raise ValueError('Missing regular '+p.name)
        with p.open('rb') as f:
            h=f.read(2048)
        if h[:4]==bytes.fromhex('3aff26ed'):raise ValueError('Expand sparse '+p.name+' before measuring')
        if h[1080:1082]!=b'\x53\xef' and h[1024:1028]!=bytes.fromhex('e2e1f5e0'):
            raise ValueError('Unknown filesystem '+p.name)
        sizes[name]=(p.stat().st_size+1048575)//1048576*1048576
    if sum(sizes.values())>GROUP:
        raise ValueError(f'Native main group exceeded by {sum(sizes.values())-GROUP} bytes')
    return {'aligned_bytes':sizes,'native_remaining_bytes':GROUP-sum(sizes.values()),'scope':'native capacity only, excludes DSU userdata'}

def prepare(out,source=None,stock=None,images=None):
    if out.exists():raise ValueError('Choose a new output directory')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work=P(tmp).resolve()
        for name in LOCK:
            data=read_checked(source,name)
            p=work/name;p.parent.mkdir(exist_ok=True,parents=True);p.write_bytes(data)
        target=work/'target/a13x';target.mkdir(parents=True)
        platform=work/'platform/mt6833';platform.mkdir(parents=True)
        # Minimal optional feature profile. Derive supported keys from this exact upstream.
        generator=work/'scripts/internal/gen_config_file.sh'
        fields=re.findall(r'GET_BUILD_VAR "(TARGET_[A-Z0-9_]+)"',generator.read_text())
        flags={k:'false' for k in fields if '_SUPPORT_' in k}
        flags.update({k:'0' for k in fields if k.startswith('TARGET_WLAN_CONFIG_') and 'BACKOFF' not in k})
        (platform/'config.sh').write_text('# Conservative offline defaults\n'+''.join(f'{k}={v}\n' for k,v in sorted(flags.items())))
        (target/'config.sh').write_text(CONFIG)
        (target/'sff.sh').write_text('SEC_FLOATING_FEATURE_LCD_CONFIG_HFR_MODE=1\n')
        status=import_stock(stock,target) if stock else 'stock camera and VINTF XML pending'
        (work/'out').mkdir()
        subprocess.run(['bash',str(generator),'a13x'],cwd=work,check=True,
                       env={'SRC_DIR':str(work),'OUT_DIR':str(work/'out'),'PATH':'/usr/bin:/bin','DEBUG':'false','GIT_CEILING_DIRECTORIES':str(work.parent)})
        values=dict(re.findall(r'^([A-Z0-9_]+)="([^"]*)"$',(work/'out/config.sh').read_text(),re.M))
        for k,v in {'TARGET_CODENAME':'a13x','TARGET_ASSERT_MODEL':'SM-A136B','TARGET_MAIN_SIZE':str(GROUP),
                    'SOURCE_PLATFORM_SDK_VERSION':'36','TARGET_OS_BUILD_SYSTEM_EXT_PARTITION':'true',
                    'TARGET_DISABLE_AVB_SIGNING':'false','TARGET_OS_FILE_SYSTEM_TYPE':'ext4'}.items():
            if values.get(k)!=v:raise ValueError('Config mismatch '+k)
        report={'config':'generated','model':'SM-A136B','source_files_checked':len(LOCK),'stock':status,
                'boot':'unverified','reported_kernel':'4.14.186','network':'Android 16 loader compatibility unresolved',
                'native_capacity':capacity(images) if images else 'unmeasured','firmware_built':False}
        # Only export target additions. Never publish upstream credentials/config or images.
        dest=work/'result';dest.mkdir()
        for sub in ['target','platform']:shutil.move(work/sub,dest/sub)
        (dest/'report.json').write_text(json.dumps(report,indent=2)+'\n')
        (dest/'target-values.json').write_text(json.dumps({k:v for k,v in values.items() if k.startswith('TARGET_')},indent=2)+'\n')
        with (dest/'a13x.patch').open('wb') as patch:
            for path in sorted(dest.glob('*/*/**/*')):
                if path.is_file():
                    diff=subprocess.run(['git','diff','--no-index','--binary','--','/dev/null',
                                         str(path.relative_to(dest))],cwd=dest,stdout=patch)
                    if diff.returncode!=1:raise ValueError('Patch export failed')
        dest.rename(out)
        return report

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    for key in ('source','stock','images','out'):cli.add_argument('--'+key,type=P,required=key=='out')
    print(json.dumps(prepare(**vars(cli.parse_args())),indent=2))
