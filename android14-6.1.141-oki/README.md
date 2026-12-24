# Android Common Kernel

Android 14 common kernel based on Linux 6.1.141, with scheduler extensions,
compressed-memory support, updated compression libraries and vendor drivers.

The vendor baseline is the OnePlus SM8650 Ace 3 Pro branch
`oneplus/sm8650_b_16.0.0_ace_3_pro`, commit
`5c8c927af4bd98f35e4d0bfd5a2d1fdba30f3b56`.

## Source layout

| Directory or file | Purpose |
| --- | --- |
| `arch/`, `include/`, `init/`, `kernel/`, `mm/` | Kernel architecture, interfaces and core implementation |
| `block/`, `crypto/`, `drivers/`, `fs/`, `net/`, `security/` | Kernel subsystems and drivers |
| `lib/`, `scripts/`, `tools/` | Libraries, Kbuild tools and supporting utilities |
| `Baseband-guard/` | Imported optional security component, including its original license |
| `arch/arm64/configs/release_defconfig` | Complete release configuration |
| `COPYING`, `LICENSES/` | Kernel licensing terms and per-file license texts |

## Build

Use a Linux host and the Android LLVM toolchain clang-r547379 (Clang 20.0.0).
The toolchain source revision is recorded in the release configuration. Install
the standard kernel build dependencies, including make, a host C compiler,
binutils, bc, bison, flex, OpenSSL development headers, libelf development
headers, Python 3 and Perl. Toolchain binaries and generated build outputs are
not part of this source tree.

```sh
export PATH=/path/to/clang-r547379/bin:$PATH
export ARCH=arm64 LLVM=1 LLVM_IAS=1
export KBUILD_BUILD_VERSION=26
make O=/path/to/output release_defconfig
make O=/path/to/output KCFLAGS="-O2 -Wno-error -ferror-limit=0" -j"$(nproc)" Image modules
```

The configuration retains the original release settings, including its version
suffix. The kernel image is written to `arch/arm64/boot/Image` below the output
directory. A complete device build also requires the matching device and vendor
modules, device trees and Android boot-image packaging inputs; this common
kernel tree does not supply those separate components.

## Licensing

The kernel is distributed under the terms described in `COPYING` and
`LICENSES/`. Each imported file retains its original copyright, authorship and
license terms. Original project additions use the SPDX identifier
`GPL-2.0-only`; this does not replace third-party or dual-license grants.
Zstandard 1.5.7 retains its upstream dual license, with the corresponding texts
in `lib/zstd/LICENSE` and `lib/zstd/COPYING`. LZ4 and other imported libraries
retain their original notices.
The imported storage protocol header retains its BSD-2-Clause-Patent grant;
the complete license text is in `LICENSES/dual/BSD-2-Clause-Patent`.

## Source delivery contents

This directory is a source-only export for the supplied release configuration.
It preserves the original kernel directory structure, executable modes and
relative symbolic links. The repository metadata, host toolchain, generated
objects, kernel images, caches, logs and private working notes are excluded.

`SOURCE_MANIFEST.sha256` lists every delivered file and its SHA-256 checksum.
For a symbolic link, the checksum covers the link-target text, rather than a
second copy of its target. Git on the upload host must preserve symbolic links
and executable file modes (`core.symlinks=true`, `core.filemode=true`).

| Source directory | Included files/links |
| --- | ---: |
| `(root)` | 57 |
| `Baseband-guard` | 12 |
| `Documentation` | 2,995 |
| `LICENSES` | 21 |
| `android` | 38 |
| `arch` | 16,830 |
| `block` | 107 |
| `certs` | 12 |
| `crypto` | 192 |
| `drivers` | 31,649 |
| `fs` | 2,129 |
| `include` | 5,997 |
| `init` | 17 |
| `io_uring` | 56 |
| `ipc` | 13 |
| `kernel` | 814 |
| `lib` | 478 |
| `mm` | 218 |
| `net` | 1,884 |
| `pgo-profiles` | 1 |
| `rust` | 30 |
| `samples` | 250 |
| `scripts` | 418 |
| `security` | 253 |
| `sound` | 2,635 |
| `tools` | 2,880 |
| `usr` | 12 |
| `virt` | 19 |

The original host-specific build wrapper and redundant applied patches are not
part of this export. Use the standard make commands above. Independent runtime
tests, selftests and memory-compression unit tests are omitted. The supplied
configuration disables those tests; enabling omitted tests requires restoring
their sources from the matching kernel baseline. Kconfig parsing files, the
enabled KUnit runtime framework, build-feature probes and FORTIFY compile-time
inputs remain because they are production build dependencies.
Kbuild descends into drivers/base/test/ and drivers/iio/test/ even with
unit tests disabled. Both directories retain their Makefiles.
`net/bpf/test_run.c` implements a kernel BPF interface and is also required by
the supplied configuration. Test-related filenames alone do not identify
optional selftests. `include/linux/rodata_test.h` supplies a required interface
for the kernel startup code, including its disabled-test stub.
Memory-compression test headers are included only when
`CONFIG_MEMCOMP_KUNIT_TEST` is enabled; enabling that option requires the
matching test sources from the complete kernel repository.

Two files for the optional `CONFIG_UNISOC_IOLIMIT` component are omitted:
`drivers/soc/oplus/storage/storage_feature_in_module/common/iolimit/iolimit.c`
and the adjacent `trace.h`. Their GPL SPDX headers conflict with their retained
Unisoc license notice, whose linked terms restrict source redistribution.
This component is not enabled in the supplied configuration. Its Kconfig and
Makefile are retained for configuration parsing and directory traversal; do
not enable this component without separately resolving its authorization.

This export covers the common kernel, not the separate device/vendor module
repositories or Android image assembly. Per-file source origins and license
notices are retained; an SPDX tag does not grant rights beyond its source
license. The memory-compression test-header includes are guarded by
`CONFIG_MEMCOMP_KUNIT_TEST`; the supplied production configuration leaves it
disabled and does not compile the test bodies.

## Uploading from Windows

Use WSL Git from this source directory, with a destination remote of your
choice. Browser uploads do not preserve symbolic links or executable modes.
`SOURCE_MODES.txt` records the original Git modes, including all delivery
metadata. Run these commands in WSL:

```sh
cd /path/to/source
git init
git config core.symlinks true
awk '{ print $2 }' SOURCE_MODES.txt | git --literal-pathspecs add -f --pathspec-from-file=-
awk '$1 == "100644" { print $2 }' SOURCE_MODES.txt | git update-index --chmod=-x --stdin
awk '$1 == "100755" { print $2 }' SOURCE_MODES.txt | git update-index --chmod=+x --stdin
```

Inspect the staged changes, commit, and push to your chosen repository.
The explicit file list includes documentation otherwise excluded by the
original kernel ignore rules. Source paths such as `aux.c` and case-only
filename differences require a Linux filesystem or corresponding Windows
filesystem support. The five affected subdirectories have case sensitivity
enabled in this export; preserve that property when copying the tree.
The mode list and checksum manifest are delivery metadata. The checksum list
excludes its own checksum.
