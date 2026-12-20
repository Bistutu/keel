//go:build darwin

package store

import (
	"os"
	"syscall"
)

func fileStatKey(fi os.FileInfo) (statKey, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return statKey{}, false
	}
	return statKey{
		dev:     uint64(st.Dev),
		ino:     uint64(st.Ino),
		size:    st.Size,
		mtimeNs: st.Mtimespec.Nano(),
		ctimeNs: st.Ctimespec.Nano(),
	}, true
}
