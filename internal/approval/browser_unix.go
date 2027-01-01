//go:build !windows

package approval

import (
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

var (
	unixBrowserCommand    = defaultUnixBrowserCommand
	darwinBrowserTimeout  = 5 * time.Second
	unixDetachedGraceWait = 300 * time.Millisecond
)

func defaultUnixBrowserCommand(targetURL string) (*exec.Cmd, browserLaunchMode, time.Duration) {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", targetURL), browserWaitStrict, darwinBrowserTimeout //nolint:gosec // Validated http(s) URL.
	}
	return exec.Command("xdg-open", targetURL), browserWaitDetached, unixDetachedGraceWait //nolint:gosec // Validated http(s) URL.
}

// OpenBrowser launches the OS default browser in a detached session so short-lived CLI exits
// under process-group-reaping shells cannot kill the launcher before the OS handles the URL.
func OpenBrowser(rawURL string) error {
	targetURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	cmd, mode, timeout := unixBrowserCommand(targetURL)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	return runBrowserCommand(cmd, mode, timeout)
}
