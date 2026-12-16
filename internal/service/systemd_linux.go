// Package service — Linux systemd --user platform binding.
package service

func platformManager() Manager {
	return &systemdManager{}
}

func platformUID() int {
	return 0
}
