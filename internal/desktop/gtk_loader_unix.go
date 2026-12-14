//go:build !windows

package desktop

import (
	"fmt"

	"github.com/ebitengine/purego"
)

func gtkLookup() (func(string) (uintptr, error), error) {
	library, err := gtkLibrary()
	if err != nil {
		return nil, err
	}
	handle, err := purego.Dlopen(library, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("загрузить GTK 3 (%s): %w", library, err)
	}
	return func(symbol string) (uintptr, error) { return purego.Dlsym(handle, symbol) }, nil
}
