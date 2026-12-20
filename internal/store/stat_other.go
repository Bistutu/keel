//go:build !linux && !darwin

package store

import "os"

func fileStatKey(fi os.FileInfo) (statKey, bool) {
	return statKey{
		size:    fi.Size(),
		mtimeNs: fi.ModTime().UnixNano(),
		ctimeNs: fi.ModTime().UnixNano(),
	}, false
}

func syncDir(string) {}
