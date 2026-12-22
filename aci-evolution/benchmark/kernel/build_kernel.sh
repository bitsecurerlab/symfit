#!/usr/bin/env bash
# Build the minimal guest kernel used by the system-mode reachability benchmarks.
#
# Usage: build_kernel.sh [work-dir]
#   work-dir defaults to $REPO/external/kernel-bench (untracked).
# Outputs: <work-dir>/out/{bzImage,vmlinux,System.map} and a configured
# kernel tree usable as KDIR for out-of-tree modules.
set -euo pipefail

KVER="${KVER:-6.6.166}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
WORK="${1:-$REPO/external/kernel-bench}"
SRC="$WORK/linux-$KVER"
OUT="$WORK/out"

mkdir -p "$WORK" "$OUT"
if [[ ! -d "$SRC" ]]; then
    tarball="$WORK/linux-$KVER.tar.xz"
    [[ -f "$tarball" ]] || curl -sSL -o "$tarball" "https://cdn.kernel.org/pub/linux/kernel/v${KVER%%.*}.x/linux-$KVER.tar.xz"
    tar -C "$WORK" -xf "$tarball"
fi

# objtool needs libelf headers. Without root, fetch libelf-dev into a local
# sysroot and point pkg-config at it.
if ! pkg-config --exists libelf 2>/dev/null; then
    SYSROOT="$WORK/sysroot"
    if [[ ! -f "$SYSROOT/usr/include/gelf.h" ]]; then
        mkdir -p "$WORK/debs" "$SYSROOT"
        (cd "$WORK/debs" && apt-get download libelf-dev >/dev/null)
        for deb in "$WORK"/debs/libelf-dev*.deb; do dpkg-deb -x "$deb" "$SYSROOT"; done
        ln -sfn "$(ldconfig -p | awk '/libelf\.so\.1 .*x86-64/{print $NF; exit}')" \
            "$SYSROOT/usr/lib/x86_64-linux-gnu/libelf.so"
    fi
    export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
    export PKG_CONFIG_PATH="$SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig"
fi

cd "$SRC"
make -s tinyconfig
./scripts/kconfig/merge_config.sh -m .config "$HERE/kconfig.fragment" >/dev/null
make -s olddefconfig
# Fail loudly if a required option was dropped by Kconfig dependencies.
for opt in MODULES SERIAL_8250_CONSOLE BLK_DEV_INITRD KALLSYMS DEVTMPFS CRC32 ZLIB_INFLATE; do
    grep -q "^CONFIG_${opt}=y" .config || { echo "missing CONFIG_${opt}" >&2; exit 1; }
done
make -s -j"$(nproc)" bzImage modules modules_prepare
cp arch/x86/boot/bzImage vmlinux System.map "$OUT/"
echo "kernel: $OUT/bzImage"
echo "KDIR:   $SRC"
