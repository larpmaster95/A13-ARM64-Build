# Private GitHub Actions build

This branch adds an isolated CI project under m136b-twrp/. It does not replace
or modify the original A13 build. The two matrix jobs target ARM32/Binder64
(a64) and ARM64 (arm64) respectively.

The input folder contains the embedded kernel (split into two pieces purely
for transfer), DTB and recovery DTBO from the user-supplied SM-M136B stock
recovery M136BXXSCDYG1. They are checked against stock-audit.json before any
compile. Keep this repository private; only these three necessary recovery
payloads were copied, not the user's original full zip.

The workflow triggers on source changes pushed to m136b-twrp-dual-abi; it
does not run on the main branch. A stock hosted runner may not have the disk
space, memory, or runtime to compile TWRP; the workflow checks space and
will report an explicit failure rather than emit an unchecked image.
Source manifest and build logs are normally saved as Actions artifacts after a successful validation. If artifact upload fails, the workflow saves the successful lab output as an unpublished draft release in this private repository. Failed compilations remain visible in the Actions job logs; no old artifacts are deleted. Successful output filenames
end in -LAB.img, not a flash-ready package. No device authorization or
installation is implied.

A later runner with sufficient storage can use ci/build-one.sh directly,
pointing at an already synchronized TWRP 12.1 source tree.
