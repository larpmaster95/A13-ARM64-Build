# UN1CA sixteen • Galaxy A13 5G SM-A136B

Engineering target for a13x / MT6833. The artifact is a **source patch only**. Never flash it or install it through DSU.

The workflow retrieves 14 SHA-256 checked control files from [UN1CA sixteen](https://github.com/salvogiangri/UN1CA/tree/0c2ea1d61ddc78ae8e6900787f9f9e7269b7b439), runs the original SDK 36 config generator, and exports a13x.patch, the target and platform directories, resolved target values and a report. No firmware download is needed for this stage.

## Local development

From this repository on Linux with Python 3.10+, Bash and Git, use a clean UN1CA checkout at the linked revision.

```bash
UN1CA_SOURCE="$HOME/UN1CA" python3 -m unittest discover -s un1ca-a13x -v
python3 un1ca-a13x/port.py --source "$HOME/UN1CA" --out target-out
git -C "$HOME/UN1CA" apply --check "$PWD/target-out/a13x.patch"
git -C "$HOME/UN1CA" apply "$PWD/target-out/a13x.patch"
```

Omit --source to fetch only the locked files. Generate a fresh patch **before** applying if adding stock inputs. Keep stock inputs and resulting proprietary XML patches local.

* Add `--stock /path/to/extracted` for vendor/build.prop (SM-A136B, a13x, vendor SDK and VNDK 31), system/etc/vintf/compatibility_matrix.device.xml and system/cameradata/camera-feature.xml. A nested system/system layout works too. This checks declared properties and XML structure only.
* Optional stock policies.json contains the exact target policy stems under keys "dvfs" and "ssrm". Supply decoded dvfs/<dvfs stem>.xml and dvfs/siop_model.xml from the matching stock build. Without them policy names remain unresolved.
* Add `--images /path/to/raw` to check system, system_ext, vendor, product and odm .img files against the 6,773,800,960 byte main group with conservative MiB alignment. This estimates native capacity only. Sparse inputs need expansion. Filesystem magic checks do not establish integrity.

## Remaining work

Geometry follows the A13 recovery BoardConfig and Alpha 6 partition budget. Target SDK 34 describes the system baseline. Board API 31 and shipping API 30 follow the device reports. LOCAL is a placeholder for verified firmware selection. Display, fingerprint, radio, WLAN, camera and power settings still need stock validation. The generator does not supply a kernel, vendor binaries or an installer.

The reported kernel is 4.14.186. Android 16 networking and BPF support remain unresolved. R17 tested a different Android 15 system and recorded post-fs-data without a verified APEX-ready marker. That log does not establish the cause. Validate the kernel, matching networking stack, VINTF, SELinux, storage and device services before packaging. No verified boot, signing or SELinux checks are disabled by this overlay.
