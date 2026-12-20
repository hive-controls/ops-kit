// Package service — Windows Task Scheduler platform binding.
package service

import "golang.org/x/sys/windows"

func platformManager() Manager {
	return &taskSchedulerManager{}
}

func platformUID() int {
	return 0
}

// currentUserSID returns the SID of the account this process runs as.
func currentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}
