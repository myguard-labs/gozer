//go:build unix

package dcc

import (
	"os"
	"syscall"
)

// keepOwner gives f the owner and group in want, if they differ.
func keepOwner(f *os.File, want os.FileInfo) error {
	have, err := f.Stat()
	if err != nil {
		return err
	}
	w, ok1 := want.Sys().(*syscall.Stat_t)
	h, ok2 := have.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || (w.Uid == h.Uid && w.Gid == h.Gid) {
		return nil
	}
	return f.Chown(int(w.Uid), int(w.Gid))
}
