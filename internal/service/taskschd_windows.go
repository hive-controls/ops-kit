// Package service — Windows Task Scheduler platform binding.
package service

func platformManager() Manager {
	return &taskSchedulerManager{}
}

func platformUID() int {
	return 0
}
