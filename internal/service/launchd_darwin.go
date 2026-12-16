// Package service — macOS LaunchAgent platform binding.
package service

import "os"

func platformManager() Manager {
	return &launchdManager{defaultUID: os.Getuid()}
}

func platformUID() int {
	return os.Getuid()
}
