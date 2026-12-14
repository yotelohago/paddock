package platform

import (
	"regexp"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// VirtFacts are unprivileged observations used to classify a Linux system.
type VirtFacts struct {
	DetectContainer string // `systemd-detect-virt --container` output ("none" or an id); "" if unavailable
	DetectVM        string // `systemd-detect-virt --vm`
	DockerEnv       bool   // /.dockerenv exists
	ContainerEnv    bool   // /run/.containerenv exists (podman)
	Cgroup          string // /proc/1/cgroup
	SysVendor       string // /sys/class/dmi/id/sys_vendor
	ProductName     string // /sys/class/dmi/id/product_name
	BiosVendor      string // /sys/class/dmi/id/bios_vendor
	ChassisAssetTag string // /sys/class/dmi/id/chassis_asset_tag
	BoardAssetTag   string // /sys/class/dmi/id/board_asset_tag (EC2 Nitro: the instance id)
	HypervisorUUID  string // /sys/hypervisor/uuid (Xen-based EC2)
}

// systemd-detect-virt ids → our technology names.
var detectVirtNames = map[string]string{
	"kvm": "kvm", "qemu": "qemu", "amazon": "kvm", "google": "kvm", "vmware": "vmware", "microsoft": "hyperv",
	"oracle": "virtualbox", "xen": "xen", "parallels": "parallels", "bhyve": "bhyve", "apple": "apple-virtualization",
	"docker": "docker", "podman": "podman", "lxc": "lxc", "lxc-libvirt": "lxc", "systemd-nspawn": "systemd-nspawn",
	"openvz": "openvz", "wsl": "wsl", "proot": "proot", "rkt": "rkt",
}

const azureAssetTag = "7783-7084-3265-9085-8269-3286-77"

var ec2InstanceRe = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)

func ptr(s string) *string { return &s }

func clean(s string) string { return strings.TrimSpace(s) }

// ClassifyLinux decides physical / vm / container, the technology and the cloud.
func ClassifyLinux(f VirtFacts) (v protocol.Virtualization) {
	v = protocol.Virtualization{Type: "physical"}
	vendor, product := clean(f.SysVendor), clean(f.ProductName)
	lv, lp, lb := strings.ToLower(vendor), strings.ToLower(product), strings.ToLower(clean(f.BiosVendor))

	// Cloud (independent of VM vs bare metal).
	switch {
	case strings.Contains(lv, "amazon ec2") || strings.Contains(lb, "amazon ec2") || strings.HasPrefix(strings.ToLower(clean(f.HypervisorUUID)), "ec2"):
		v.Cloud = ptr("aws")
	case strings.Contains(lv, "google") || strings.Contains(lp, "google compute engine"):
		v.Cloud = ptr("gcp")
	case clean(f.ChassisAssetTag) == azureAssetTag:
		v.Cloud = ptr("azure")
	}

	// EC2 (Nitro) puts the instance id in the board asset tag. A container
	// on the instance isn't the instance, so it's set below for VMs only.
	ec2ID := ""
	if v.Cloud != nil && *v.Cloud == "aws" && ec2InstanceRe.MatchString(clean(f.BoardAssetTag)) {
		ec2ID = clean(f.BoardAssetTag)
	}
	defer func() {
		if ec2ID != "" && v.Type != "container" {
			v.InstanceID = ptr(ec2ID)
		}
	}()

	// Containers first: a container on a VM is still a container.
	if c := clean(f.DetectContainer); c != "" && c != "none" {
		v.Type, v.Technology = "container", ptr(nameOr(detectVirtNames[c], c))
		return v
	}
	switch {
	case f.DockerEnv:
		v.Type, v.Technology = "container", ptr("docker")
		return v
	case f.ContainerEnv:
		v.Type, v.Technology = "container", ptr("podman")
		return v
	case strings.Contains(f.Cgroup, "kubepods"):
		v.Type, v.Technology = "container", ptr("containerd")
		return v
	case strings.Contains(f.Cgroup, "/docker"):
		v.Type, v.Technology = "container", ptr("docker")
		return v
	case strings.Contains(f.Cgroup, "/lxc"):
		v.Type, v.Technology = "container", ptr("lxc")
		return v
	}

	// EC2 bare metal (i3.metal, mac2.metal…) is physical even though it's in a cloud.
	if strings.HasSuffix(lp, ".metal") {
		return v
	}
	if d := clean(f.DetectVM); d != "" && d != "none" {
		v.Type, v.Technology = "vm", ptr(nameOr(detectVirtNames[d], d))
		return v
	}
	// DMI fallback when systemd-detect-virt isn't available.
	dmi := lv + " " + lp
	for _, m := range []struct{ needle, tech string }{
		{"apple virtualization", "apple-virtualization"}, {"qemu", "qemu"}, {"kvm", "kvm"}, {"vmware", "vmware"},
		{"virtualbox", "virtualbox"}, {"innotek", "virtualbox"}, {"parallels", "parallels"}, {"xen", "xen"},
		{"bochs", "qemu"}, {"amazon ec2", "kvm"}, {"google compute engine", "kvm"},
	} {
		if strings.Contains(dmi, m.needle) {
			v.Type, v.Technology = "vm", ptr(m.tech)
			return v
		}
	}
	if strings.Contains(lv, "microsoft corporation") && strings.Contains(lp, "virtual machine") {
		v.Type, v.Technology = "vm", ptr("hyperv")
	}
	return v
}

func nameOr(name, fallback string) string {
	if name != "" {
		return name
	}
	return fallback
}

// ClassifyDarwin uses kern.hv_vmm_present and hw.model.
func ClassifyDarwin(hvVMMPresent bool, model string) protocol.Virtualization {
	if !hvVMMPresent {
		return protocol.Virtualization{Type: "physical"}
	}
	tech := "unknown"
	switch m := strings.ToLower(model); {
	case strings.HasPrefix(m, "virtualmac"):
		tech = "apple-virtualization"
	case strings.Contains(m, "vmware"):
		tech = "vmware"
	case strings.Contains(m, "parallels"):
		tech = "parallels"
	}
	return protocol.Virtualization{Type: "vm", Technology: ptr(tech)}
}

// NormalizeArch maps kernel/Go names to the ones Paddock shows.
func NormalizeArch(machine string) string {
	switch m := strings.ToLower(clean(machine)); m {
	case "aarch64", "arm64":
		return "arm64"
	case "x86_64", "amd64":
		return "x86_64"
	case "armv7l", "armv7":
		return "armv7"
	case "armv6l":
		return "armv6"
	case "i686", "i386", "386":
		return "x86"
	default:
		return m
	}
}

// daemonMatches matches a process name against daemon names, allowing build
// variants such as Alpine's "sshd.pam" but not per-session helpers ("sshd-session").
func daemonMatches(comm string, names []string) bool {
	for _, n := range names {
		if comm == n || strings.HasPrefix(comm, n+".") {
			return true
		}
	}
	return false
}

// JunkFirmwareUUID reports placeholder SMBIOS UUIDs some boards ship with.
func JunkFirmwareUUID(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff",
		"03000200-0400-0500-0006-000700080009", "00020003-0004-0005-0006-000700080009":
		return true
	}
	return false
}
