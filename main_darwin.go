package main

import "runtime"

func init() {
	// Quartz requires the graphical event loop on the process startup thread.
	runtime.LockOSThread()
}
