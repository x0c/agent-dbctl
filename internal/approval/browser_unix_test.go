//go:build !windows

package approval

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOpenBrowserRejectsInvalidURLs(t *testing.T) {
	for _, raw := range []string{"", "   ", "file:///etc/passwd", "-a", "javascript:alert(1)", "http://"} {
		if err := OpenBrowser(raw); err == nil {
			t.Fatalf("expected OpenBrowser(%q) to fail, got nil", raw)
		}
	}
}

func TestOpenBrowserStrictHandoffWaitsAndDetachesPGID(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "handoff.txt")
	origCmd := unixBrowserCommand
	t.Cleanup(func() { unixBrowserCommand = origCmd })

	unixBrowserCommand = func(targetURL string) (*exec.Cmd, browserLaunchMode, time.Duration) {
		script := `sleep 0.08; pgid=$(ps -o pgid= -p $$ | tr -d ' '); printf "%s|%s" "$pgid" "$1" > "$2"`
		return exec.Command("/bin/sh", "-c", script, "_", targetURL, marker), browserWaitStrict, 2 * time.Second
	}

	wantURL := "https://dbctl.example.com/approvals/apr_strict"
	if err := OpenBrowser(wantURL); err != nil {
		t.Fatalf("OpenBrowser returned error: %v", err)
	}

	// Marker MUST already exist when OpenBrowser returns (proving handoff finished before caller exits).
	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("expected marker file immediately after OpenBrowser returned: %v", err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(raw)), "|", 2)
	if len(parts) != 2 {
		t.Fatalf("unexpected marker contents: %q", string(raw))
	}
	childPGID, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatalf("parse child PGID %q: %v", parts[0], err)
	}
	if childPGID == syscall.Getpgrp() {
		t.Fatalf("expected launcher in detached PGID (Setsid), got parent PGID %d", childPGID)
	}
	if parts[1] != wantURL {
		t.Fatalf("expected URL %q, got %q", wantURL, parts[1])
	}
}

func TestOpenBrowserStrictPropagatesStderrError(t *testing.T) {
	origCmd := unixBrowserCommand
	t.Cleanup(func() { unixBrowserCommand = origCmd })

	unixBrowserCommand = func(targetURL string) (*exec.Cmd, browserLaunchMode, time.Duration) {
		return exec.Command("/bin/sh", "-c", `echo "LSOpenURLsWithRole failed: -10810" >&2; exit 1`), browserWaitStrict, 2 * time.Second
	}

	err := OpenBrowser("https://dbctl.example.com/approvals/apr_fail")
	if err == nil {
		t.Fatal("expected error from failing launcher, got nil")
	}
	if !strings.Contains(err.Error(), "LSOpenURLsWithRole failed") {
		t.Fatalf("expected stderr detail in error, got %v", err)
	}
}

func TestOpenBrowserStrictTimesOutHungLauncher(t *testing.T) {
	origCmd := unixBrowserCommand
	t.Cleanup(func() { unixBrowserCommand = origCmd })

	unixBrowserCommand = func(targetURL string) (*exec.Cmd, browserLaunchMode, time.Duration) {
		return exec.Command("/bin/sh", "-c", `sleep 5`), browserWaitStrict, 120 * time.Millisecond
	}

	start := time.Now()
	err := OpenBrowser("https://dbctl.example.com/approvals/apr_timeout")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout message, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("expected prompt timeout, took %v", elapsed)
	}
}

func TestOpenBrowserDetachedCatchesImmediateFailure(t *testing.T) {
	origCmd := unixBrowserCommand
	t.Cleanup(func() { unixBrowserCommand = origCmd })

	unixBrowserCommand = func(targetURL string) (*exec.Cmd, browserLaunchMode, time.Duration) {
		return exec.Command("/bin/sh", "-c", `exit 3`), browserWaitDetached, 300 * time.Millisecond
	}

	if err := OpenBrowser("https://dbctl.example.com/approvals/apr_xdg_err"); err == nil {
		t.Fatal("expected immediate failure from detached launcher, got nil")
	}
}

// TestOpenBrowserPGIDKillHelper is invoked as a subprocess by TestOpenBrowserDetachedSurvivesParentPGIDKill.
func TestOpenBrowserPGIDKillHelper(t *testing.T) {
	marker := os.Getenv("AGENT_DBCTL_TEST_PGID_MARKER")
	if marker == "" {
		return
	}
	origCmd := unixBrowserCommand
	t.Cleanup(func() { unixBrowserCommand = origCmd })

	unixBrowserCommand = func(targetURL string) (*exec.Cmd, browserLaunchMode, time.Duration) {
		script := `sleep 0.22; printf "survived:%s" "$1" > "$2"`
		return exec.Command("/bin/sh", "-c", script, "_", targetURL, marker), browserWaitDetached, 40 * time.Millisecond
	}

	if err := OpenBrowser("https://dbctl.example.com/approvals/apr_pgid"); err != nil {
		t.Fatalf("helper OpenBrowser failed: %v", err)
	}
}

func TestOpenBrowserDetachedSurvivesParentPGIDKill(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	marker := filepath.Join(t.TempDir(), "survived.txt")
	helper := exec.Command(exe, "-test.run=^TestOpenBrowserPGIDKillHelper$")
	helper.Env = append(os.Environ(), "AGENT_DBCTL_TEST_PGID_MARKER="+marker)
	helper.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := helper.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	helperPID := helper.Process.Pid
	if err := helper.Wait(); err != nil {
		t.Fatalf("helper exited with error: %v", err)
	}

	// Simulate an agent shell runner immediately killing the command's entire process group on exit.
	_ = syscall.Kill(-helperPID, syscall.SIGKILL)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if raw, rErr := os.ReadFile(marker); rErr == nil {
			got := string(raw)
			want := "survived:https://dbctl.example.com/approvals/apr_pgid"
			if got == want {
				return
			}
			t.Fatalf("unexpected marker content: %q (want %q)", got, want)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("detached browser launcher was killed by parent PGID reap (marker %s never created)", fmt.Sprint(marker))
}
