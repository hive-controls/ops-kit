//go:build !windows

package service

// currentUserSID returns "" off Windows: a Windows task is registered only on
// Windows, so a task rendered elsewhere (in tests) names no user.
func currentUserSID() (string, error) {
	return "", nil
}
