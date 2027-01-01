//go:build windows

package approval

import (
	"os/exec"
	"syscall"
	"time"
)

const (
	winDetachedProcess       = 0x00000008
	winCreateNewProcessGroup = 0x00000200
)

var windowsDetachedGraceWait = 1500 * time.Millisecond

// OpenBrowser launches the Windows default browser in a detached process group and waits
// briefly for ShellExecute handoff before returning.
func OpenBrowser(rawURL string) error {
	targetURL, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL) //nolint:gosec // Validated http(s) URL.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winDetachedProcess | winCreateNewProcessGroup,
		HideWindow:    true,
	}
	return runBrowserCommand(cmd, browserWaitDetached, windowsDetachedGraceWait)
}
