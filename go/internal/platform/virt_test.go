package platform

import "testing"

func TestClassifyLinux(t *testing.T) {
	s := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	tests := []struct {
		name             string
		f                VirtFacts
		typ, tech, cloud string
	}{
		{"bare metal", VirtFacts{DetectContainer: "none", DetectVM: "none", SysVendor: "Dell Inc.", ProductName: "PowerEdge R640"}, "physical", "", ""},
		{"lima on Apple Silicon", VirtFacts{DetectContainer: "none", DetectVM: "apple", SysVendor: "Apple Inc.", ProductName: "Apple Virtualization Generic Platform"}, "vm", "apple-virtualization", ""},
		{"lima without systemd-detect-virt", VirtFacts{ProductName: "Apple Virtualization Generic Platform"}, "vm", "apple-virtualization", ""},
		{"EC2 nitro VM", VirtFacts{DetectContainer: "none", DetectVM: "amazon", SysVendor: "Amazon EC2", ProductName: "t4g.small"}, "vm", "kvm", "aws"},
		{"EC2 xen (old)", VirtFacts{DetectVM: "xen", HypervisorUUID: "ec2e1916-..."}, "vm", "xen", "aws"},
		{"EC2 bare metal", VirtFacts{DetectVM: "none", SysVendor: "Amazon EC2", ProductName: "i3.metal"}, "physical", "", "aws"},
		{"docker on EC2", VirtFacts{DetectContainer: "docker", DetectVM: "amazon", SysVendor: "Amazon EC2"}, "container", "docker", "aws"},
		{"docker without systemd", VirtFacts{DockerEnv: true}, "container", "docker", ""},
		{"podman", VirtFacts{ContainerEnv: true}, "container", "podman", ""},
		{"kubernetes pod", VirtFacts{Cgroup: "0::/kubepods/besteffort/pod123/abc"}, "container", "containerd", ""},
		{"lxc via detect-virt", VirtFacts{DetectContainer: "lxc"}, "container", "lxc", ""},
		{"wsl", VirtFacts{DetectContainer: "wsl"}, "container", "wsl", ""},
		{"proxmox/qemu by DMI", VirtFacts{SysVendor: "QEMU", ProductName: "Standard PC (Q35 + ICH9, 2009)"}, "vm", "qemu", ""},
		{"vmware", VirtFacts{DetectVM: "vmware"}, "vm", "vmware", ""},
		{"hyper-v by DMI", VirtFacts{SysVendor: "Microsoft Corporation", ProductName: "Virtual Machine"}, "vm", "hyperv", ""},
		{"azure", VirtFacts{DetectVM: "microsoft", SysVendor: "Microsoft Corporation", ChassisAssetTag: azureAssetTag}, "vm", "hyperv", "azure"},
		{"gcp", VirtFacts{DetectVM: "google", SysVendor: "Google", ProductName: "Google Compute Engine"}, "vm", "kvm", "gcp"},
		{"raspberry pi", VirtFacts{DetectVM: "none"}, "physical", "", ""},
		{"unknown detect-virt id kept", VirtFacts{DetectVM: "acrn"}, "vm", "acrn", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := ClassifyLinux(tt.f)
			if v.Type != tt.typ || s(v.Technology) != tt.tech || s(v.Cloud) != tt.cloud {
				t.Fatalf("got %s/%s/%s, want %s/%s/%s", v.Type, s(v.Technology), s(v.Cloud), tt.typ, tt.tech, tt.cloud)
			}
		})
	}
}

func TestClassifyDarwinAndArch(t *testing.T) {
	if v := ClassifyDarwin(false, "Mac15,12"); v.Type != "physical" {
		t.Fatal(v)
	}
	if v := ClassifyDarwin(true, "VirtualMac2,1"); v.Type != "vm" || *v.Technology != "apple-virtualization" {
		t.Fatal(v)
	}
	for in, want := range map[string]string{"aarch64": "arm64", "amd64": "x86_64", "x86_64": "x86_64", "armv7l": "armv7", "riscv64": "riscv64"} {
		if got := NormalizeArch(in); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

func TestDaemonMatches(t *testing.T) {
	for comm, want := range map[string]bool{"sshd": true, "sshd.pam": true, "sshd-session": false, "sshd-session.pa": false, "dropbear": true, "bash": false} {
		if got := daemonMatches(comm, []string{"sshd", "dropbear"}); got != want {
			t.Errorf("%s: %v", comm, got)
		}
	}
}

func TestEC2InstanceID(t *testing.T) {
	vm := ClassifyLinux(VirtFacts{SysVendor: "Amazon EC2", DetectVM: "amazon", BoardAssetTag: "i-0abc123def4567890"})
	if vm.InstanceID == nil || *vm.InstanceID != "i-0abc123def4567890" {
		t.Fatalf("vm: %+v", vm)
	}
	if c := ClassifyLinux(VirtFacts{SysVendor: "Amazon EC2", DockerEnv: true, BoardAssetTag: "i-0abc123def4567890"}); c.InstanceID != nil {
		t.Fatal("a container on the instance isn't the instance")
	}
	if o := ClassifyLinux(VirtFacts{SysVendor: "QEMU", BoardAssetTag: "i-0abc123def4567890"}); o.InstanceID != nil {
		t.Fatal("not on AWS")
	}
}
