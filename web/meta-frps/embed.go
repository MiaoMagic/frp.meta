//go:build !noweb

// Package metafrps embeds the frp.meta web-login frontend resources.
package metafrps

import (
	"embed"
	"io/fs"
)

//go:embed login assets
var embeddedFS embed.FS

// FS returns the embedded login page and asset files.
func FS() fs.FS {
	return embeddedFS
}
