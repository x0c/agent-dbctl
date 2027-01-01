package approval

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type browserLaunchMode int

const (
	// browserWaitStrict waits for the OS launcher to finish handing off the URL
	// (used on macOS where /usr/bin/open exits immediately after LaunchServices accepts the URL).
	browserWaitStrict browserLaunchMode = iota
	// browserWaitDetached detaches stdio to /dev/null and waits only for a brief grace window
	// to surface immediate launcher errors without blocking if the launcher stays attached to the browser.
	browserWaitDetached
)

const maxBrowserStderrBytes = 4096

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

func validateBrowserURL(rawURL string) (string, error) {
	clean := strings.TrimSpace(rawURL)
	if clean == "" {
		return "", errors.New("browser URL is empty")
	}
	u, err := url.Parse(clean)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid browser URL %q", clean)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported browser URL scheme %q", u.Scheme)
	}
	return clean, nil
}

func runBrowserCommand(cmd *exec.Cmd, mode browserLaunchMode, timeout time.Duration) error {
	devNull, devErr := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if devErr == nil {
		cmd.Stdin = devNull
		cmd.Stdout = devNull
		if mode == browserWaitDetached {
			cmd.Stderr = devNull
		}
		defer func() { _ = devNull.Close() }()
	}

	var stderrBuf *boundedBuffer
	if mode == browserWaitStrict {
		stderrBuf = &boundedBuffer{max: maxBrowserStderrBytes}
		cmd.Stderr = stderrBuf
	}

	if err := cmd.Start(); err != nil {
		return err
	}

	type waitOutcome struct {
		err error
	}
	done := make(chan waitOutcome, 1)
	go func() {
		done <- waitOutcome{err: cmd.Wait()}
	}()

	if timeout <= 0 {
		return nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-done:
		if res.err != nil {
			if stderrBuf != nil {
				if msg := stderrBuf.String(); msg != "" {
					return fmt.Errorf("%w: %s", res.err, msg)
				}
			}
			return res.err
		}
		return nil
	case <-timer.C:
		if mode == browserWaitDetached {
			// Launcher is detached in its own session/group and still running (e.g. xdg-open cold-starting a browser).
			// Return promptly while the background waiter reaps the child if this process stays alive.
			return nil
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
		}
		if stderrBuf != nil {
			if msg := stderrBuf.String(); msg != "" {
				return fmt.Errorf("browser launcher timed out after %s: %s", timeout, msg)
			}
		}
		return fmt.Errorf("browser launcher timed out after %s", timeout)
	}
}
