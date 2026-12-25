//go:build !unix

package sysinfo

import "github.com/Bistutu/keel/internal/model"

func collectDiskStatfs(_ *model.HostMetrics, _ string) {}
