#!/bin/bash
# Build Firecracker/vmm-bootable kernels from the exact kernelCTF lts-6.12.114
# configuration, for reproducing the assoc_array shortcut-chain bug.
#
# kernelCTF's image only has virtio-pci; vmm/Firecracker uses virtio-mmio and
# configures the guest NIC through the kernel `ip=` boot parameter.  Add
# CONFIG_VIRTIO_MMIO(+cmdline devices) and CONFIG_IP_PNP; keep everything else
# identical.  Text KASLR is inert under Firecracker (KASLR_FLAG is never set),
# so the link-time symbol addresses are used at runtime.
#
# Produces:
#   kctf-lts-6.12.114-fc        vulnerable
#   kctf-lts-6.12.114-fc-fixed  + upstream fix 48691075b0ad (control)
# and keeps unstripped vmlinux copies in $HOME/assoc-array for nm/pahole.
#
# Run on the test server (192.168.41.108).
set -euo pipefail

KERNEL_VERSION="6.12.114"
NAME_VULN="kctf-lts-6.12.114-fc"
NAME_FIXED="kctf-lts-6.12.114-fc-fixed"
HOME_DIR="$HOME/assoc-array"
BUILD_DIR="${BUILD_DIR:-/tmp/kernel-build-assoc-${KERNEL_VERSION}}"
OUTPUT_DIR="/var/lib/vmm/images/kernels"
NPROC=$(nproc)
SUDO="sudo"

STAGE="${1:-all}"

log() { echo -e "\e[32m[INFO]\e[0m $*"; }
err() { echo -e "\e[31m[ERROR]\e[0m $*" >&2; exit 1; }

mkdir -p "$BUILD_DIR" "$HOME_DIR"
cd "$BUILD_DIR"

if [ ! -d "linux-${KERNEL_VERSION}" ]; then
    if [ ! -f "linux-${KERNEL_VERSION}.tar.xz" ]; then
        log "Downloading linux-${KERNEL_VERSION}.tar.xz"
        curl -sSL -o "linux-${KERNEL_VERSION}.tar.xz" \
            "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"
    fi
    log "Extracting"
    tar xf "linux-${KERNEL_VERSION}.tar.xz"
fi
cd "linux-${KERNEL_VERSION}"

if [ ! -f .config ]; then
    log "Installing kernelCTF lts-6.12.114 .config"
    cp "$HOME_DIR/lts-6.12.114.config" .config
    ./scripts/config --enable CONFIG_VIRTIO_MMIO
    ./scripts/config --enable CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES
    ./scripts/config --enable CONFIG_IP_PNP
    make olddefconfig >/dev/null
fi

verify_config() {
    local missing=0
    for o in CONFIG_VIRTIO_MMIO=y CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y \
             CONFIG_VIRTIO_BLK=y CONFIG_VIRTIO_NET=y CONFIG_KEYS=y \
             CONFIG_DEBUG_INFO=y CONFIG_KALLSYMS_ALL=y CONFIG_EXT4_FS=y \
             CONFIG_SERIAL_8250_CONSOLE=y CONFIG_IP_PNP=y; do
        grep -q "^$o" .config || { echo "  MISSING: $o"; missing=1; }
    done
    [ "$missing" -eq 0 ] || err "required kernel config missing"
    log "config verified ($(grep -c '=y' .config) =y options)"
}

install_vmlinux() {
    local name="$1" unstripped="$2"
    log "Installing $name"
    cp "$unstripped" "$HOME_DIR/vmlinux-${name}"
    nm -n "$unstripped" > "$HOME_DIR/System.map-${name}"
    objcopy --strip-debug "$unstripped" "$BUILD_DIR/vmlinux.${name}.stripped"
    $SUDO cp "$BUILD_DIR/vmlinux.${name}.stripped" "$OUTPUT_DIR/$name"
    $SUDO ls -la "$OUTPUT_DIR/$name"
}

build_vmlinux() {
    log "Building vmlinux with -j$NPROC (this takes a while)"
    make -j"$NPROC" vmlinux
}

if [ "$STAGE" = "vuln" ] || [ "$STAGE" = "all" ]; then
    verify_config
    build_vmlinux
    install_vmlinux "$NAME_VULN" "vmlinux"
    log "VULN BUILD COMPLETE: $NAME_VULN"
fi

if [ "$STAGE" = "fixed" ] || [ "$STAGE" = "all" ]; then
    if ! grep -q "A shortcut has to lead to a node" lib/assoc_array.c; then
        log "Applying upstream fix (48691075b0ad) for 6.12"
        patch -p1 < "$HOME_DIR/fix_48691075b0ad-6.12.patch" \
            || err "fix patch failed"
    fi
    grep -q "A shortcut has to lead to a node" lib/assoc_array.c \
        || err "fix not present after patch"
    log "Fix present; rebuilding"
    build_vmlinux
    install_vmlinux "$NAME_FIXED" "vmlinux"
    log "FIXED BUILD COMPLETE: $NAME_FIXED"
fi

log "DONE"
