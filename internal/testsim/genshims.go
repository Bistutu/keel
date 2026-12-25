//go:build ignore

package main

import (
	"fmt"
	"os"

	"github.com/Bistutu/keel/internal/testsim"
)

func main() {
	outDir := "scripts/sim-shims"
	if len(os.Args) > 1 && os.Args[1] != "" {
		outDir = os.Args[1]
	}
	if err := testsim.InstallShimsAt(outDir, ""); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("installed %d shims + _common.sh into %s\n", len(testsim.ShimNames()), outDir)
}
