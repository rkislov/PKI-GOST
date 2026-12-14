package main

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	runtime.LockOSThread()
	reportDesktopError = func(err error) {
		message, convertErr := windows.UTF16PtrFromString(err.Error())
		if convertErr != nil {
			return
		}
		title, _ := windows.UTF16PtrFromString("ЦУС-ГОСТ")
		box := windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")
		_, _, _ = box.Call(0, uintptr(unsafe.Pointer(message)), uintptr(unsafe.Pointer(title)), 0x10)
		runtime.KeepAlive(message)
		runtime.KeepAlive(title)
	}
}
