//go:build windows

package proctree

import (
	"os"

	"golang.org/x/sys/windows"
)

func discardTypedInput(f *os.File) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd()))
}
