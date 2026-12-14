// Package assets contains the visual resources embedded in the application.
package assets

import _ "embed"

// IconPNG is the desktop application icon.
//
//go:embed cus-gost-256.png
var IconPNG []byte
