package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// The .exe is built as a GUI program (no console window flashing at login), so
// when it's run from a terminal with a command, it borrows that terminal for output
// unless stdout/stderr is already redirected to a pipe or file.
func attachConsole() {
	if len(os.Args) < 2 {
		return
	}
	hasOut := false
	if st, err := os.Stdout.Stat(); err == nil && st != nil {
		hasOut = true
	}
	hasErr := false
	if st, err := os.Stderr.Stat(); err == nil && st != nil {
		hasErr = true
	}
	if hasOut && hasErr {
		return
	}
	k := windows.NewLazySystemDLL("kernel32.dll")
	const attachParent = ^uintptr(0) // ATTACH_PARENT_PROCESS
	if r, _, _ := k.NewProc("AttachConsole").Call(attachParent); r == 0 {
		return
	}
	if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
		if !hasOut {
			os.Stdout = f
		}
		if !hasErr {
			os.Stderr = f
		}
	}
}

func processAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	return windows.GetExitCodeProcess(h, &code) == nil && code == 259 // STILL_ACTIVE
}
