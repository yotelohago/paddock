//go:build windows

package containers

// socketOwner: containers aren't managed on Windows.
func socketOwner(string) (string, error) { return "", nil }
