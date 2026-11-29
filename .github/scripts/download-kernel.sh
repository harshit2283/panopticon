#!/usr/bin/env bash
# Download a specific kernel version for virtme-ng testing.
# Usage: download-kernel.sh <version>
# Example: download-kernel.sh 5.15
# Optional: DRY_RUN=1 to resolve and validate URLs without downloading.
#
# Fetches the Ubuntu mainline linux-image-unsigned AND linux-modules packages
# and unpacks both into KERNEL_DIR as a root layout (boot/vmlinuz-KVER,
# lib/modules/KVER). The modules are required: these configs build 9p,
# 9pnet_virtio and overlayfs as modules, and virtme-ng mounts the host
# rootfs over 9p. vng finds the modules from the image path (it walks up
# from boot/vmlinuz-KVER to the directory holding lib/modules) and puts the
# ones it needs into its initramfs; given a vmlinuz alone, it boots with no
# initramfs and the guest panics with "VFS: Unable to mount root fs".
# The image path is printed, and exported as KERNEL_IMAGE to $GITHUB_ENV
# when that is set.

set -euo pipefail

VERSION="${1:?Usage: download-kernel.sh <version>}"
BASE_URL="https://kernel.ubuntu.com/mainline"

KERNEL_DIR="/tmp/kernel"
mkdir -p "$KERNEL_DIR"

echo "Downloading kernel ${VERSION}..."

# Restrict to expected matrix versions.
case "$VERSION" in
    5.4|5.10|5.14|5.15|6.1|6.8) ;;
    *)
        echo "Unknown kernel version: $VERSION"
        echo "Supported versions: 5.4, 5.10, 5.14, 5.15, 6.1, 6.8"
        exit 1
        ;;
esac

version_re="$(printf '%s' "$VERSION" | sed 's/\./\\./g')"

echo "Resolving latest Ubuntu mainline directory for ${VERSION}.x..."
mainline_index="$(curl -fsSL "${BASE_URL}/")"
latest_dir="$(
    printf '%s\n' "$mainline_index" \
    | grep -Eo "href=\"v${version_re}\.[0-9]+/\"" \
    | sed -E 's/^href="(v[^"]+)\/"$/\1/' \
    | sort -V \
    | tail -n 1
)"

if [ -z "$latest_dir" ]; then
    echo "ERROR: No Ubuntu mainline directory found for ${VERSION}.x under ${BASE_URL}/" >&2
    exit 1
fi

amd64_dir_url="${BASE_URL}/${latest_dir}/amd64/"
echo "Resolved directory: ${latest_dir}"
echo "Searching package list in ${amd64_dir_url}"

amd64_index="$(curl -fsSL "$amd64_dir_url")"

# resolve_deb PACKAGE_PREFIX: the newest generic amd64 .deb of that package.
resolve_deb() {
    printf '%s\n' "$amd64_index" \
    | grep -Eo "href=\"$1-[^\"]*-generic[^\"]*_amd64\\.deb\"" \
    | sed -E 's/^href="([^"]+)"$/\1/' \
    | sort -V \
    | tail -n 1
}

URLS=()
for pkg in linux-image-unsigned linux-modules; do
    deb_name="$(resolve_deb "$pkg")"
    if [ -z "$deb_name" ]; then
        echo "ERROR: No ${pkg} generic amd64 .deb found in ${amd64_dir_url}" >&2
        exit 1
    fi
    url="${amd64_dir_url}${deb_name}"
    echo "Resolved package: ${deb_name}"
    echo "Validating URL: ${url}"
    if ! curl -fsI "$url" >/dev/null; then
        echo "ERROR: Resolved package URL is not reachable: ${url}" >&2
        exit 1
    fi
    URLS+=("$url")
done

if [ "${DRY_RUN:-0}" = "1" ]; then
    echo "DRY_RUN=1 set; metadata resolution and URL validation succeeded."
    printf 'Would download: %s\n' "${URLS[@]}"
    exit 0
fi

# Start from an empty directory, so the only image and modules in it are
# this version's.
rm -rf "$KERNEL_DIR"
mkdir -p "$KERNEL_DIR"
for url in "${URLS[@]}"; do
    deb_file="$KERNEL_DIR/$(basename "$url")"
    echo "Fetching: $url"
    curl -fsSL --retry 3 -o "$deb_file" "$url"
    dpkg-deb -x "$deb_file" "$KERNEL_DIR"
    rm -f "$deb_file"
done

shopt -s nullglob
images=("$KERNEL_DIR"/boot/vmlinuz-*)
if [ "${#images[@]}" -ne 1 ]; then
    echo "ERROR: expected one boot/vmlinuz-* in the image package, found ${#images[@]}" >&2
    exit 1
fi
KERNEL_IMAGE="${images[0]}"
KVER="${KERNEL_IMAGE##*/vmlinuz-}"
MODDIR="$KERNEL_DIR/lib/modules/$KVER"
# The modules virtme-ng needs to mount the host rootfs (9p over virtio) and
# its overlays must be in the modules package, for this exact release.
for mod in fs/9p/9p net/9p/9pnet_virtio fs/overlayfs/overlay; do
    found=("$MODDIR"/kernel/"$mod".ko*)
    if [ "${#found[@]}" -eq 0 ] &&
        ! grep -q "/${mod}\.ko" "$MODDIR/modules.builtin" 2>/dev/null; then
        echo "ERROR: ${mod} is neither a module in ${MODDIR} nor built in" >&2
        exit 1
    fi
done

echo "Kernel ready: $KERNEL_IMAGE"
echo "Modules: $MODDIR ($(find "$MODDIR" -name '*.ko*' | wc -l) modules)"
echo "Version: $(file "$KERNEL_IMAGE")"
if [ -n "${GITHUB_ENV:-}" ]; then
    echo "KERNEL_IMAGE=$KERNEL_IMAGE" >>"$GITHUB_ENV"
fi
