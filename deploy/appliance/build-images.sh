#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

VERSION="dev"
BINARY_PATH="${REPO_ROOT}/bin/gatecontrold-linux-amd64"
OUTPUT_DIR="${REPO_ROOT}/dist/appliance"
DISK_SIZE="4G"
BASE_IMAGE=""
KEEP_RAW=0
DEBIAN_IMAGE_URL="${DEBIAN_IMAGE_URL:-https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-amd64.raw}"

usage() {
  cat <<EOF
GateControl Virtual Appliance Image Builder
Usage: sudo $0 [options]

Options:
  --version <ver>       Appliance version tag (default: dev)
  --binary <path>       Path to gatecontrold-linux-amd64 (default: ../../bin/gatecontrold-linux-amd64)
  --output <dir>        Output directory for images (default: ../../dist/appliance)
  --disk-size <size>    Target virtual disk size (default: 4G)
  --base-image <path>   Optional local Debian 12 bookworm nocloud .raw image
  --keep-raw            Also keep uncompressed .raw in output directory
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:?Missing value for --version}"
      shift 2
      ;;
    --binary)
      BINARY_PATH="${2:?Missing value for --binary}"
      shift 2
      ;;
    --output)
      OUTPUT_DIR="${2:?Missing value for --output}"
      shift 2
      ;;
    --disk-size)
      DISK_SIZE="${2:?Missing value for --disk-size}"
      shift 2
      ;;
    --base-image)
      BASE_IMAGE="${2:?Missing value for --base-image}"
      shift 2
      ;;
    --keep-raw)
      KEEP_RAW=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: build-images.sh must be run as root (use sudo)." >&2
  exit 1
fi

for cmd in losetup parted e2fsck resize2fs chroot qemu-img zstd tar sha256sum curl blkid stat; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found in PATH." >&2
    exit 1
  fi
done

if [[ ! -f "$BINARY_PATH" ]]; then
  echo "ERROR: compiled binary not found at $BINARY_PATH" >&2
  exit 1
fi

SERVICE_FILE="${REPO_ROOT}/deploy/gatecontrold.service"
VERIFY_FILE="${REPO_ROOT}/deploy/verify-linux.sh"
CONSOLE_FILE="${SCRIPT_DIR}/gatecontrol-console.sh"
OVF_TEMPLATE="${SCRIPT_DIR}/template.ovf"
OVF_VALIDATOR="${SCRIPT_DIR}/validate-ovf.sh"

for req in "$SERVICE_FILE" "$VERIFY_FILE" "$CONSOLE_FILE" "$OVF_TEMPLATE" "$OVF_VALIDATOR"; do
  if [[ ! -f "$req" ]]; then
    echo "ERROR: required file missing: $req" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d /tmp/gatecontrol-appliance.XXXXXX)"
MOUNT_DIR="${WORK_DIR}/rootfs"
RAW_IMG="${WORK_DIR}/gatecontrol-${VERSION}.raw"
LOOP_DEV=""

cleanup_mounts() {
  for sub in dev/pts dev proc sys run; do
    if mountpoint -q "${MOUNT_DIR}/${sub}" 2>/dev/null; then
      umount -lf "${MOUNT_DIR}/${sub}" || true
    fi
  done
  if mountpoint -q "$MOUNT_DIR" 2>/dev/null; then
    umount -lf "$MOUNT_DIR" || true
  fi
}

cleanup() {
  cleanup_mounts
  if [[ -n "$LOOP_DEV" ]]; then
    losetup -d "$LOOP_DEV" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p "$MOUNT_DIR" "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

echo "==> [1/6] Preparing Debian 12 (bookworm) nocloud base image..."
if [[ -n "$BASE_IMAGE" ]]; then
  if [[ ! -f "$BASE_IMAGE" ]]; then
    echo "ERROR: base image not found: $BASE_IMAGE" >&2
    exit 1
  fi
  cp "$BASE_IMAGE" "$RAW_IMG"
else
  echo "    Downloading ${DEBIAN_IMAGE_URL}..."
  curl -fL --retry 3 --retry-delay 5 -o "$RAW_IMG" "$DEBIAN_IMAGE_URL"
fi

echo "==> [2/6] Expanding raw disk to ${DISK_SIZE} and resizing root partition..."
truncate -s "$DISK_SIZE" "$RAW_IMG"
LOOP_DEV="$(losetup --find --show --partscan "$RAW_IMG")"
partprobe "$LOOP_DEV" 2>/dev/null || true
sleep 1

if command -v sgdisk >/dev/null 2>&1; then
  sgdisk -e "$LOOP_DEV" >/dev/null 2>&1 || true
fi

ROOT_PART=""
for p in "${LOOP_DEV}"p*; do
  [[ -b "$p" ]] || continue
  if [[ "$(blkid -o value -s TYPE "$p" 2>/dev/null || true)" == "ext4" ]]; then
    ROOT_PART="$p"
    break
  fi
done
if [[ -z "$ROOT_PART" ]]; then
  ROOT_PART="${LOOP_DEV}p1"
fi
if [[ ! -b "$ROOT_PART" ]]; then
  echo "ERROR: could not detect root ext4 partition on $LOOP_DEV" >&2
  exit 1
fi

PART_NUM="${ROOT_PART##*p}"
parted -s "$LOOP_DEV" resizepart "$PART_NUM" 100%
e2fsck -f -y "$ROOT_PART" || true
resize2fs "$ROOT_PART"

echo "==> [3/6] Mounting rootfs and copying GateControl binaries & units..."
mount "$ROOT_PART" "$MOUNT_DIR"
mount --bind /dev "${MOUNT_DIR}/dev"
mount --bind /dev/pts "${MOUNT_DIR}/dev/pts"
mount -t proc proc "${MOUNT_DIR}/proc"
mount -t sysfs sysfs "${MOUNT_DIR}/sys"
mount --bind /run "${MOUNT_DIR}/run"

if [[ -f /etc/resolv.conf ]]; then
  cp -L /etc/resolv.conf "${MOUNT_DIR}/etc/resolv.conf"
fi

install -m 0755 "$BINARY_PATH" "${MOUNT_DIR}/usr/local/bin/gatecontrold"
install -m 0755 "$VERIFY_FILE" "${MOUNT_DIR}/usr/local/bin/gatecontrol-verify"
install -m 0755 "$CONSOLE_FILE" "${MOUNT_DIR}/usr/local/bin/gatecontrol-console"
install -m 0644 "$SERVICE_FILE" "${MOUNT_DIR}/etc/systemd/system/gatecontrold.service"

cat > "${MOUNT_DIR}/etc/sysctl.d/99-gatecontrol.conf" <<EOF
net.ipv4.ip_forward = 1
net.ipv4.conf.all.route_localnet = 1
EOF

mkdir -p "${MOUNT_DIR}/etc/systemd/network"
cat > "${MOUNT_DIR}/etc/systemd/network/10-wan.network" <<EOF
[Match]
Name=eth0

[Network]
DHCP=ipv4
EOF

cat > "${MOUNT_DIR}/etc/systemd/network/20-lan.network" <<EOF
[Match]
Name=eth1

[Network]
Address=192.168.100.1/24
ConfigureWithoutCarrier=yes
EOF

mkdir -p "${MOUNT_DIR}/etc/systemd/system/getty@tty1.service.d"
cat > "${MOUNT_DIR}/etc/systemd/system/getty@tty1.service.d/override.conf" <<EOF
[Service]
ExecStart=
ExecStart=-/usr/local/bin/gatecontrol-console
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
Restart=always
RestartSec=2
EOF

cat > "${MOUNT_DIR}/etc/systemd/system/gatecontrol-firstboot.service" <<EOF
[Unit]
Description=GateControl First-Boot SSH Host Key Generator
Before=ssh.service sshd.service
ConditionPathExistsGlob=!/etc/ssh/ssh_host_*_key

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

echo "==> [4/6] Provisioning packages, appliance config, and cleaning image inside chroot..."
chroot "$MOUNT_DIR" /usr/bin/env DEBIAN_FRONTEND=noninteractive bash -euo pipefail <<'CHROOT_EOF'
echo "gatecontrol" > /etc/hostname

apt-get update
apt-get install -y --no-install-recommends \
  nftables \
  iproute2 \
  dnsmasq \
  wireguard-tools \
  conntrack \
  ca-certificates \
  curl \
  openssh-server \
  open-vm-tools \
  qemu-guest-agent \
  hyperv-daemons

# GateControl supervises its own dnsmasq instance
systemctl disable dnsmasq || true

# Predictable eth0 (WAN) / eth1 (LAN) interface naming across hypervisors
if [[ -f /etc/default/grub ]]; then
  if grep -q '^GRUB_CMDLINE_LINUX=' /etc/default/grub; then
    sed -i 's/^GRUB_CMDLINE_LINUX="\(.*\)"/GRUB_CMDLINE_LINUX="\1 net.ifnames=0 biosdevname=0"/' /etc/default/grub
  else
    echo 'GRUB_CMDLINE_LINUX="net.ifnames=0 biosdevname=0"' >> /etc/default/grub
  fi
  update-grub || true
fi

if ! id -u gatecontrol >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin gatecontrol
fi

mkdir -p /etc/gatecontrol /var/lib/gatecontrol /var/lib/gatecontrol/backups \
  /etc/gatecontrol/accounting /etc/gatecontrol/ips /etc/gatecontrol/mihomo \
  /etc/gatecontrol/dnsmasq /etc/gatecontrol/certs/custom

/usr/local/bin/gatecontrold --data=/etc/gatecontrol --init-appliance
chown -R gatecontrol:gatecontrol /etc/gatecontrol /var/lib/gatecontrol
chmod 0750 /etc/gatecontrol /var/lib/gatecontrol

systemctl enable systemd-networkd.service || true
systemctl enable gatecontrold.service
systemctl enable gatecontrol-firstboot.service
systemctl enable ssh.service || true
systemctl enable open-vm-tools.service || true
systemctl enable qemu-guest-agent.service || true
systemctl enable hv-kvp-daemon.service || true

# Image cleanup before packaging
apt-get autoremove -y
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
: > /etc/machine-id
rm -f /var/lib/dbus/machine-id
rm -f /etc/ssh/ssh_host_*
find /var/log -type f -exec truncate -s 0 {} +
rm -f /root/.bash_history
CHROOT_EOF

fstrim -v "$MOUNT_DIR" || true
cleanup_mounts

if command -v zerofree >/dev/null 2>&1; then
  echo "    Zeroing free blocks with zerofree..."
  zerofree "$ROOT_PART" || true
fi

losetup -d "$LOOP_DEV"
LOOP_DEV=""

echo "==> [5/6] Converting raw image to KVM (qcow2), Hyper-V (vhdx), ESXi (ova), and Bare-Metal (raw.zst)..."
QCOW2_OUT="${OUTPUT_DIR}/gatecontrol-${VERSION}-kvm.qcow2"
VHDX_OUT="${OUTPUT_DIR}/gatecontrol-${VERSION}-hyperv.vhdx"
OVA_OUT="${OUTPUT_DIR}/gatecontrol-${VERSION}-esxi.ova"
ZST_OUT="${OUTPUT_DIR}/gatecontrol-${VERSION}-generic.raw.zst"

qemu-img convert -f raw -O qcow2 -c "$RAW_IMG" "$QCOW2_OUT"
qemu-img convert -f raw -O vhdx -o subformat=dynamic "$RAW_IMG" "$VHDX_OUT"
zstd -T0 -19 -f "$RAW_IMG" -o "$ZST_OUT"

if [[ "$KEEP_RAW" -eq 1 ]]; then
  cp "$RAW_IMG" "${OUTPUT_DIR}/gatecontrol-${VERSION}-generic.raw"
fi

# Build ESXi OVA (streamOptimized VMDK + OVF 1.0 + SHA-256 MF, .ovf first in tar)
OVA_STAGE="${WORK_DIR}/ova"
mkdir -p "$OVA_STAGE"
VMDK_NAME="gatecontrol-${VERSION}-disk1.vmdk"
VMDK_PATH="${OVA_STAGE}/${VMDK_NAME}"
qemu-img convert -f raw -O vmdk -o subformat=streamOptimized "$RAW_IMG" "$VMDK_PATH"

DISK_FILE_SIZE="$(stat -c%s "$VMDK_PATH")"
DISK_CAPACITY_BYTES="$(stat -c%s "$RAW_IMG")"

sed \
  -e "s|{{VERSION}}|${VERSION}|g" \
  -e "s|{{DISK_FILENAME}}|${VMDK_NAME}|g" \
  -e "s|{{DISK_FILE_SIZE}}|${DISK_FILE_SIZE}|g" \
  -e "s|{{DISK_CAPACITY_BYTES}}|${DISK_CAPACITY_BYTES}|g" \
  -e "s|{{VCPU_COUNT}}|2|g" \
  -e "s|{{MEMORY_MB}}|2048|g" \
  "$OVF_TEMPLATE" > "${OVA_STAGE}/gatecontrol.ovf"

(
  cd "$OVA_STAGE"
  OVF_SHA="$(sha256sum gatecontrol.ovf | awk '{print $1}')"
  VMDK_SHA="$(sha256sum "$VMDK_NAME" | awk '{print $1}')"
  cat > gatecontrol.mf <<EOF
SHA256(gatecontrol.ovf)= ${OVF_SHA}
SHA256(${VMDK_NAME})= ${VMDK_SHA}
EOF
  "$OVF_VALIDATOR" --ovf gatecontrol.ovf --mf gatecontrol.mf
  tar --format=ustar -cf "$OVA_OUT" gatecontrol.ovf gatecontrol.mf "$VMDK_NAME"
)

"$OVF_VALIDATOR" --ova "$OVA_OUT"

echo "==> [6/6] Generating SHA256SUMS..."
(
  cd "$OUTPUT_DIR"
  sha256sum "gatecontrol-${VERSION}-kvm.qcow2" \
            "gatecontrol-${VERSION}-hyperv.vhdx" \
            "gatecontrol-${VERSION}-esxi.ova" \
            "gatecontrol-${VERSION}-generic.raw.zst" > SHA256SUMS
  cat SHA256SUMS
)

echo "SUCCESS: Appliance images built in ${OUTPUT_DIR}"
