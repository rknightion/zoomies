//go:build darwin

package machine

import (
	"context"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// defaultMacSource reads this Mac through its sysctls and the stock top.
// golang.org/x/sys/unix is what a binary built without cgo has to reach them.
func defaultMacSource() *macSource {
	return newMacSource(runtime.NumCPU(), func(name string) ([]byte, error) { return unix.SysctlRaw(name) }, runTop)
}

// macCPUWindow is how long top watches before it prints the sample that
// counts. Its first sample is an average since boot, which says nothing about
// now, so the figure is read from the second.
const macCPUWindow = 5 * time.Second

// runTop runs the stock top for two samples, one window apart, with nothing
// from the agent's environment and a locale that writes decimals with a point.
func runTop(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/top", "-l", "2", "-s", strconv.Itoa(int(macCPUWindow/time.Second)), "-n", "0")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	return string(out), err
}
