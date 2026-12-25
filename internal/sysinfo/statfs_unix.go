//go:build unix

package sysinfo

import (
	"syscall"

	"github.com/Bistutu/keel/internal/model"
)

func collectDiskStatfs(m *model.HostMetrics, path string) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return
	}
	bsize := uint64(st.Bsize)
	total := uint64(st.Blocks) * bsize
	free := uint64(st.Bavail) * bsize
	m.DiskTotalBytes = total
	if total >= free {
		m.DiskUsedBytes = total - free
	}
	if st.Files > 0 && st.Files >= st.Ffree {
		m.DiskInodePercent = round2(float64(st.Files-st.Ffree) / float64(st.Files) * 100)
	}
}
