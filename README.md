# A13 One UI 6.1 ARM64 — Alpha 5 CI migration

SM-A136B only. Reuses the original offline Alpha 5 builder; this is NOT Alpha 6, a boot image, an Odin package, or permission to flash. No device writes, policy changes or credential changes. Static name checks do not prove ABI versions, runtime namespaces, startup, AVB or storage behavior.

## Option A: GitHub-hosted Linux

Create a **private** repository. Upload these source files including `.github/workflows/alpha5.yml`. Do not commit firmware, private logs or personal data. Only use firmware inputs you have permission to store on GitHub. If unsure, use Option B instead.

Use Python 3.10+ on your Windows PC. From the extracted repository folder, run (replace paths with your existing ones):

```cmd
python input_assets.py prepare --alpha4 "C:\path\to\your-existing-Alpha3-or-Alpha4.zip" --stock "C:\path\to\A13-DYK2-Alpha5-stock.zip" --dependencies "C:\path\to\Alpha5-vold-dependencies.zip" --runtime "C:\path\to\A13-Alpha5-Offline-Candidate-Builder\runtime-libs" --out release-assets
```

Use the *same* Alpha3/4 input that generated the uploaded Alpha5 report, not the Alpha5 output. All seven APEX library files must match the report. The command splits input archives into <=1 GiB release assets and writes a manifest. Create a private repository release tagged `alpha5-inputs` and attach every file in `release-assets` (including manifest). Alternatively, with authenticated GitHub CLI, use PowerShell:

```powershell
$assets = (Get-ChildItem .\release-assets -File).FullName
gh release create alpha5-inputs --repo OWNER/REPO --title "Private Alpha5 inputs" --notes "Offline ROM research inputs" $assets
```

Actions > A13 Alpha 5 CI - offline candidate > Run workflow. Select `audit`, `ubuntu-24.04`, `release`, `alpha5-inputs`. If successful, select `build`. Standard GitHub-hosted disk capacity is limited; build may stop at the preflight. Use a Linux larger runner or self-hosted Linux runner label with at least 25 GB free space (30 GB recommended) if needed. GitHub storage and compute quotas may apply. Never make the repo or its releases public.

## Option B: self-hosted Linux, inputs remain local

Register a Linux runner with a unique label such as `a13-builder`; only run trusted code on it. Install Python 3.10+ and e2fsprogs. Put the existing inputs in a directory **outside** the checkout:

```
/srv/a13-inputs/
  alpha4.zip
  stock.zip
  dependencies.zip
  runtime-libs/   # seven existing APEX libraries
```

Set repository Settings > Secrets and variables > Actions > Variables > `A13_INPUT_DIR` to that directory. Run the workflow with runner `a13-builder`, source `local`, mode `audit` or `build`. No release upload required. Successful builds do upload an offline candidate artifact to the private repository. For entirely local storage, invoke `build_alpha5.py` directly with the equivalent paths and omit artifact upload. Use a dedicated runner and no personal data.

## Outputs

- `Alpha5-report.json`, filesystem check logs and SHA256SUMS for a successful build.
- `A13-OneUI61-ARM64-Alpha5-OFFLINE-CANDIDATE.zip` only after all original offline checks pass.
- Input system and all seven runtime hashes pinned to the user's uploaded Alpha5 report; product/system_ext/vendor hashes checked, even in audit mode. Report includes count of versioned ELF symbol entries, not version compatibility.

This migration uses the existing kernel and firmware inputs only; the kernel v0.6 source project is separate and not present in this archive. It does not build or flash a kernel, boot image, or full device firmware. Full image execution and GitHub-hosted workflow have not been tested here; first run should be audit. Output image hashes can differ because ext4 metadata or compression can vary.

The standalone `elf_audit.py` CLI requires a donor-map.json absent from the original ZIP. The builder imports its ELF parser only; CI does not invoke that separate CLI.
