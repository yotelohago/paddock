package agent

import "fmt"

// What SecureDataDir does with each of the agent's data directories on
// Windows, decided from what it finds there (OS-agnostic, so it's tested
// everywhere). %ProgramData% lets every user create folders, so
// C:\ProgramData\Paddock may exist before the agent is installed, made by
// someone who wants to read or change the agent's credentials and trust:
// as its owner they could change its permissions back whatever the agent
// sets, and as a junction it could point anywhere.

// dirOwner is who owns an existing directory.
type dirOwner int

const (
	ownerOther            dirOwner = iota
	ownerSystem                    // LocalSystem
	ownerAdministrators            // the Administrators group
	ownerTrustedInstaller          // Windows' own installer service
	ownerAdminUser                 // a local account in Administrators (an admin ran enroll elevated)
)

// dataDirState is what was found at one path.
type dataDirState struct {
	Exists    bool
	Reparse   bool // a junction, symlink or other reparse point
	IsDir     bool
	Owner     dirOwner
	OwnerName string // for messages
}

type dataDirAction int

const (
	dataDirCreate dataDirAction = iota // create it, owned by Administrators, locked down
	dataDirAdopt                       // ours already (or an admin's): lock it down again
)

// decideDataDir refuses a directory the agent can't trust and says whether
// to create or adopt the rest.
func decideDataDir(path string, st dataDirState) (dataDirAction, error) {
	switch {
	case !st.Exists:
		return dataDirCreate, nil
	case st.Reparse:
		return 0, fmt.Errorf("%s is a link (junction or symlink), not a folder: someone may have pointed it elsewhere. Remove it and try again", path)
	case !st.IsDir:
		return 0, fmt.Errorf("%s isn't a folder: remove it and try again", path)
	case st.Owner == ownerOther:
		who := st.OwnerName
		if who == "" {
			who = "an unknown account"
		}
		return 0, fmt.Errorf("%s is owned by %s, not SYSTEM or Administrators: whoever created it could change the agent's files. "+
			"Remove it, or if it's yours take ownership (takeown /a /r /d y /f \"%s\"), and try again", path, who, path)
	}
	return dataDirAdopt, nil
}
