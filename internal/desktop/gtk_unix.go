//go:build !darwin && !windows

package desktop

func gtkLibrary() (string, error) { return "libgtk-3.so.0", nil }
