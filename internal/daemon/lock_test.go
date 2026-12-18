package daemon

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDaemonLockExclusivityAndRelease(t *testing.T) {
	stateDir := t.TempDir()

	lock1, err := AcquireDaemonLock(stateDir)
	if err != nil {
		t.Fatalf("first AcquireDaemonLock: %v", err)
	}

	start := time.Now()
	lock2, err := AcquireDaemonLock(stateDir)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrLockHeld) {
		if lock2 != nil {
			_ = lock2.Close()
		}
		t.Fatalf("second AcquireDaemonLock err=%v, want ErrLockHeld", err)
	}
	if elapsed > time.Second {
		t.Fatalf("second AcquireDaemonLock blocked for %v, expected immediate failure", elapsed)
	}

	if err := lock1.Close(); err != nil {
		t.Fatalf("lock1.Close: %v", err)
	}
	// Closing twice must be idempotent.
	if err := lock1.Close(); err != nil {
		t.Fatalf("second lock1.Close: %v", err)
	}

	lock3, err := AcquireDaemonLock(stateDir)
	if err != nil {
		t.Fatalf("AcquireDaemonLock after release: %v", err)
	}
	if err := lock3.Close(); err != nil {
		t.Fatalf("lock3.Close: %v", err)
	}
}

func TestDaemonLockCrossProcessExclusivity(t *testing.T) {
	stateDir := t.TempDir()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cmd := exec.Command(exe, "-test.run=^TestDaemonLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"DSERVE_TEST_LOCK_HELPER=1",
		"DSERVE_TEST_LOCK_DIR="+stateDir,
	)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start lock helper process: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read helper ready line: %v", err)
	}
	if strings.TrimSpace(line) != "LOCKED" {
		t.Fatalf("helper reported %q, want LOCKED", strings.TrimSpace(line))
	}

	// While child holds lock, parent acquisition must fail immediately with ErrLockHeld.
	start := time.Now()
	lock, err := AcquireDaemonLock(stateDir)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrLockHeld) {
		if lock != nil {
			_ = lock.Close()
		}
		t.Fatalf("AcquireDaemonLock while child holds lock: err=%v, want ErrLockHeld", err)
	}
	if elapsed > time.Second {
		t.Fatalf("AcquireDaemonLock blocked for %v while child held lock", elapsed)
	}

	// Release child by closing stdin and wait for exit.
	if err := stdin.Close(); err != nil {
		t.Fatalf("close helper stdin: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper process exited with error: %v", err)
	}

	// After child exits, lock must be acquirable immediately.
	lock, err = AcquireDaemonLock(stateDir)
	if err != nil {
		t.Fatalf("AcquireDaemonLock after child exit: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatalf("Close lock after child exit: %v", err)
	}
}

func TestDaemonLockHelperProcess(t *testing.T) {
	if os.Getenv("DSERVE_TEST_LOCK_HELPER") != "1" {
		return
	}
	stateDir := os.Getenv("DSERVE_TEST_LOCK_DIR")
	lock, err := AcquireDaemonLock(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper AcquireDaemonLock failed: %v\n", err)
		os.Exit(2)
	}
	fmt.Println("LOCKED")
	_, _ = bufio.NewReader(os.Stdin).ReadByte()
	_ = lock.Close()
	os.Exit(0)
}
