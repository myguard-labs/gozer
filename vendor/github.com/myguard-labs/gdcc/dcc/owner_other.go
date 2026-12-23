//go:build !unix

package dcc

import "os"

// keepOwner does nothing: file owners are a Unix matter.
func keepOwner(*os.File, os.FileInfo) error { return nil }
