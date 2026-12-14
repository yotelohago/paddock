package platform

import "testing"

func TestSoftwareParsers(t *testing.T) {
	deb := ParseTabbed([]byte("openssl\t3.0.15-1~deb12u1\tarm64\tinstall ok installed\nold-pkg\t1.0\tall\tdeinstall ok config-files\nbash\t5.2.15-2+b7\tarm64\tinstall ok installed\n"), "deb")
	if len(deb) != 2 || deb[0].Name != "openssl" || deb[0].Version != "3.0.15-1~deb12u1" || deb[0].Arch != "arm64" || deb[1].Name != "bash" {
		t.Fatalf("deb: %+v", deb)
	}
	rpm := ParseTabbed([]byte("gpg-pubkey\t3228467c-613798eb\t(none)\nopenssl\t3.2.2-9.el9\taarch64\n"), "rpm")
	if len(rpm) != 2 || rpm[0].Arch != "" || rpm[1].Version != "3.2.2-9.el9" {
		t.Fatalf("rpm: %+v", rpm)
	}
	apk := ParseApkInstalled([]byte("busybox-1.36.1-r29 aarch64 {busybox} (GPL-2.0-only) [installed]\nlibcrypto3-3.3.2-r1 aarch64 {openssl} (Apache-2.0) [installed]\nWARNING: something\n"))
	if len(apk) != 2 || apk[0].Name != "busybox" || apk[0].Version != "1.36.1-r29" || apk[1].Name != "libcrypto3" || apk[1].Version != "3.3.2-r1" {
		t.Fatalf("apk: %+v", apk)
	}
	brew := ParseBrewVersions([]byte("git 2.46.0 2.47.1\ngo 1.23.4\n"), "brew")
	if len(brew) != 2 || brew[0].Version != "2.47.1" {
		t.Fatalf("brew: %+v", brew)
	}
}
