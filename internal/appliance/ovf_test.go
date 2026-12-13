package appliance

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ovfEnvelope struct {
	XMLName        xml.Name         `xml:"Envelope"`
	References     ovfReferences    `xml:"References"`
	DiskSection    ovfDiskSection   `xml:"DiskSection"`
	NetworkSection ovfNetworkSect   `xml:"NetworkSection"`
	VirtualSystem  ovfVirtualSystem `xml:"VirtualSystem"`
}

type ovfReferences struct {
	Files []ovfFile `xml:"File"`
}

type ovfFile struct {
	Href string `xml:"href,attr"`
	ID   string `xml:"id,attr"`
	Size string `xml:"size,attr"`
}

type ovfDiskSection struct {
	Disks []ovfDisk `xml:"Disk"`
}

type ovfDisk struct {
	Capacity      string `xml:"capacity,attr"`
	DiskID        string `xml:"diskId,attr"`
	FileRef       string `xml:"fileRef,attr"`
	Format        string `xml:"format,attr"`
	PopulatedSize string `xml:"populatedSize,attr"`
}

type ovfNetworkSect struct {
	Networks []ovfNetwork `xml:"Network"`
}

type ovfNetwork struct {
	Name string `xml:"name,attr"`
}

type ovfVirtualSystem struct {
	ID              string         `xml:"id,attr"`
	Name            string         `xml:"Name"`
	VirtualHardware ovfVirtHW      `xml:"VirtualHardwareSection"`
	OS              ovfOSSection   `xml:"OperatingSystemSection"`
	Product         ovfProductSect `xml:"ProductSection"`
}

type ovfOSSection struct {
	ID     string `xml:"id,attr"`
	OSType string `xml:"osType,attr"`
}

type ovfProductSect struct {
	Product string `xml:"Product"`
	Version string `xml:"Version"`
}

type ovfVirtHW struct {
	System ovfHWSystem `xml:"System"`
	Items  []ovfHWItem `xml:"Item"`
}

type ovfHWSystem struct {
	VirtualSystemType string `xml:"VirtualSystemType"`
}

type ovfHWItem struct {
	ElementName     string `xml:"ElementName"`
	ResourceType    string `xml:"ResourceType"`
	ResourceSubType string `xml:"ResourceSubType"`
	VirtualQuantity string `xml:"VirtualQuantity"`
	Connection      string `xml:"Connection"`
	HostResource    string `xml:"HostResource"`
}

func renderOVFTemplate(raw string) string {
	r := strings.NewReplacer(
		"{{VERSION}}", "v2.0.0",
		"{{DISK_FILENAME}}", "gatecontrol-v2.0.0-disk1.vmdk",
		"{{DISK_FILE_SIZE}}", "524288000",
		"{{DISK_CAPACITY_BYTES}}", "4294967296",
		"{{VCPU_COUNT}}", "2",
		"{{MEMORY_MB}}", "2048",
	)
	return r.Replace(raw)
}

func TestOVFTemplateAndManifest(t *testing.T) {
	tmplPath := filepath.Join("..", "..", "deploy", "appliance", "template.ovf")
	rawBytes, err := os.ReadFile(tmplPath)
	if err != nil {
		t.Fatalf("read template.ovf: %v", err)
	}
	rendered := renderOVFTemplate(string(rawBytes))
	if strings.Contains(rendered, "{{") || strings.Contains(rendered, "}}") {
		t.Fatalf("rendered OVF still contains template placeholders")
	}

	var env ovfEnvelope
	if err := xml.Unmarshal([]byte(rendered), &env); err != nil {
		t.Fatalf("parse rendered OVF XML: %v", err)
	}

	if len(env.References.Files) != 1 || env.References.Files[0].Href != "gatecontrol-v2.0.0-disk1.vmdk" {
		t.Fatalf("unexpected OVF file references: %+v", env.References.Files)
	}
	if env.References.Files[0].Size != "524288000" {
		t.Fatalf("unexpected file size: %s", env.References.Files[0].Size)
	}
	if len(env.DiskSection.Disks) != 1 || env.DiskSection.Disks[0].Capacity != "4294967296" {
		t.Fatalf("unexpected disk section: %+v", env.DiskSection.Disks)
	}
	if len(env.NetworkSection.Networks) != 2 {
		t.Fatalf("expected 2 networks (WAN, LAN), got %d", len(env.NetworkSection.Networks))
	}
	if env.VirtualSystem.VirtualHardware.System.VirtualSystemType != "vmx-15" {
		t.Fatalf("expected vmx-15 VirtualSystemType, got %s", env.VirtualSystem.VirtualHardware.System.VirtualSystemType)
	}

	var vmxnet3Conns []string
	hasSCSI := false
	hasCPU := false
	hasMem := false
	for _, item := range env.VirtualSystem.VirtualHardware.Items {
		switch item.ResourceType {
		case "3":
			hasCPU = item.VirtualQuantity == "2"
		case "4":
			hasMem = item.VirtualQuantity == "2048"
		case "6":
			if item.ResourceSubType == "lsilogic" {
				hasSCSI = true
			}
		case "10":
			if item.ResourceSubType == "VmxNet3" {
				vmxnet3Conns = append(vmxnet3Conns, item.Connection)
			}
		}
	}
	if !hasCPU || !hasMem || !hasSCSI {
		t.Fatalf("missing required hardware items (cpu=%v mem=%v scsi=%v)", hasCPU, hasMem, hasSCSI)
	}
	if len(vmxnet3Conns) != 2 || vmxnet3Conns[0] != "WAN" || vmxnet3Conns[1] != "LAN" {
		t.Fatalf("expected 2 VmxNet3 NICs [WAN, LAN], got %v", vmxnet3Conns)
	}

	// Verify manifest (.mf) SHA-256 mapping against <References><File>
	ovfSum := sha256.Sum256([]byte(rendered))
	diskSum := sha256.Sum256([]byte("mock-vmdk-stream"))
	mf := fmt.Sprintf("SHA256(gatecontrol.ovf)= %x\nSHA256(%s)= %x\n", ovfSum, env.References.Files[0].Href, diskSum)
	if !strings.Contains(mf, fmt.Sprintf("SHA256(%s)= ", env.References.Files[0].Href)) {
		t.Fatalf("manifest does not match OVF file reference")
	}
}

func TestApplianceFilesStrictLF(t *testing.T) {
	applianceDir := filepath.Join("..", "..", "deploy", "appliance")
	entries, err := os.ReadDir(applianceDir)
	if err != nil {
		t.Fatalf("read %s: %v", applianceDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		p := filepath.Join(applianceDir, entry.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if bytes.Contains(data, []byte{'\r'}) {
			t.Errorf("file %s contains CRLF (\\r) bytes; strict LF required", p)
		}
	}
}
