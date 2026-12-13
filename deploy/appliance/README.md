# GateControl Virtual Appliance Images

Pre-built Debian 12 (`bookworm`) virtual gateway appliance images with `gatecontrold`, `nftables`, `iproute2`, `dnsmasq`, `wireguard-tools`, `conntrack`, and guest agents (`open-vm-tools`, `qemu-guest-agent`, `hyperv-daemons`).

## Default Network & Credentials

- **NIC 1 (`eth0`, WAN):** DHCP client
- **NIC 2 (`eth1`, LAN):** Static `192.168.100.1/24` (with DHCP server `192.168.100.100–192.168.100.220`)
- **Admin Web UI:** `https://192.168.100.1:27520/admin` (accessible from LAN; isolated from WAN)
- **Default Admin Password:** `GateControl!2026` (change immediately on first login)
- **Console (`tty1`):** Interactive admin menu (`gatecontrol-console`) for changing LAN IP, resetting admin password/2FA, running `verify-linux.sh`, reboot/shutdown, or opening a root shell.

Verify image integrity before import:

```bash
sha256sum -c SHA256SUMS
```

---

## 1. VMware ESXi (7.0 / 8.0) & Workstation / Fusion (`*.ova`)

Image: `gatecontrol-<ver>-esxi.ova` (OVF 1.0, `vmx-15`, `lsilogic` SCSI, 2x `VmxNet3` NICs, 2 vCPU, 2048 MB RAM).

1. In vSphere / ESXi Host Client, choose **Create / Register VM** -> **Deploy a virtual machine from an OVF or OVA file**.
2. Upload `gatecontrol-<ver>-esxi.ova`.
3. Map the two logical networks:
   - **WAN** -> external/ISP port group
   - **LAN** -> internal office port group
4. Power on the VM and open the VM console (`tty1`) to see the assigned WAN IP and LAN Web UI URL.

---

## 2. Proxmox VE / KVM (`*.qcow2`)

Image: `gatecontrol-<ver>-kvm.qcow2`.

```bash
VMID=120
qm create $VMID --name gatecontrol --memory 2048 --cores 2 --cpu host \
  --scsihw virtio-scsi-pci --ostype l26 \
  --net0 virtio,bridge=vmbr0 \
  --net1 virtio,bridge=vmbr1 \
  --agent enabled=1

qm importdisk $VMID gatecontrol-<ver>-kvm.qcow2 local-lvm
qm set $VMID --scsi0 local-lvm:vm-$VMID-disk-0 --boot order=scsi0
qm start $VMID
```

> `net0` (`eth0`) is WAN (DHCP) and `net1` (`eth1`) is LAN (`192.168.100.1/24`).

---

## 3. Microsoft Hyper-V (`*.vhdx`)

Image: `gatecontrol-<ver>-hyperv.vhdx` (dynamic VHDX).

1. In **Hyper-V Manager**, create a **New Virtual Machine**:
   - **Generation:** Generation 1 (or Generation 2 with Secure Boot disabled)
   - **Memory:** 2048 MB (or higher)
   - **Networking:** Connect the first adapter to the **WAN** External Virtual Switch
   - **Virtual Hard Disk:** Select **Use an existing virtual hard disk** -> `gatecontrol-<ver>-hyperv.vhdx`
2. Open **Settings** -> **Add Hardware** -> **Network Adapter** and connect the second adapter to the **LAN** Internal/External Virtual Switch.
3. Start the VM and connect to the console to view status and Web UI URL.

---

## 4. Bare-Metal / Generic (`*.raw.zst`)

Image: `gatecontrol-<ver>-generic.raw.zst`.

Write directly to the target disk (replace `/dev/sdX` with your target drive):

```bash
zstdcat gatecontrol-<ver>-generic.raw.zst | sudo dd of=/dev/sdX bs=4M status=progress conv=fsync
```

---

## Building Locally on Linux

```bash
# 1. Build gatecontrold-linux-amd64 with embedded Web UI
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/gatecontrold-linux-amd64 ./cmd/gatecontrold

# 2. Build all 4 appliance images + SHA256SUMS
sudo deploy/appliance/build-images.sh --version v2.0.0 --binary bin/gatecontrold-linux-amd64 --output dist/appliance
```
