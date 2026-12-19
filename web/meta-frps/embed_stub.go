//go:build noweb

// Package metafrps provides an empty filesystem when web assets are excluded
// from the build (the "noweb" tag).
package metafrps

import (
	"io/fs"
)

type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }

// FS returns an empty filesystem for noweb builds.
func FS() fs.FS {
	return emptyFS{}
}
