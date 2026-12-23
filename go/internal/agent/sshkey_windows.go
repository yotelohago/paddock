//go:build !readonly && windows

package agent

import "errors"

func appendAuthorizedKey(home string, uid, gid int, line, identity string) (bool, string, error) {
	return false, "", errors.New("installing SSH keys isn't supported on Windows yet")
}
