package agent

import (
	"golang.org/x/sys/windows/registry"
)

// msiUpgradeCode is the Paddock MSI's UpgradeCode (packaging/windows/paddock.wxs).
const msiUpgradeCode = "6c1f4a2e-6a4f-4c0b-9a8f-0f2d6d1c7a51"

// gatherInstallFacts: Windows Installer registers every product of an
// upgrade code under Installer\UpgradeCodes\<packed code>.
func gatherInstallFacts(f *installFacts) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Classes\Installer\UpgradeCodes\`+packGUID(msiUpgradeCode), registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	names, err := k.ReadValueNames(0)
	f.MSI = err == nil && len(names) > 0
}
