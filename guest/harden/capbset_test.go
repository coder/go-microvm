// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package harden

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// capbsetHelperEnv marks the re-executed copy of the test binary that does the
// actual dropping. Dropping from the bounding set is irreversible and now
// process-wide, so it must not happen in the process running the other tests.
const capbsetHelperEnv = "GO_MICROVM_CAPBSET_HELPER"

// helperThreads is the number of extra OS threads the helper pins before it
// drops. A per-thread prctl leaves these threads untouched, which is the
// regression this test guards against.
const helperThreads = 8

// TestDropBoundingCapsAppliesToEveryThread checks that the bounding set is
// uniform across the whole process after dropping.
//
// prctl(PR_CAPBSET_DROP) affects only the calling thread. The Go runtime moves
// goroutines between threads, so a plain prctl drops the capability on whichever
// thread happened to run it and leaves every other thread alone. Children
// inherit the bounding set of the thread that forked them, so the hardening then
// applies to an arbitrary subset of descendants and the same command succeeds or
// fails depending on scheduling.
//
// PR_CAPBSET_DROP is checked against the initial user namespace, so this needs
// real CAP_SETPCAP and cannot borrow it from a new user namespace.
func TestDropBoundingCapsAppliesToEveryThread(t *testing.T) {
	if os.Getenv(capbsetHelperEnv) == "1" {
		dropAndCheckEveryThread(t)
		return
	}

	t.Parallel()
	requireAllThreadsSyscall(t)
	requireSetPCap(t)

	cmd := exec.Command("/proc/self/exe", "-test.run=^"+t.Name()+"$", "-test.v=true")
	cmd.Env = append(os.Environ(), capbsetHelperEnv+"=1")

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "helper output:\n%s", out)
}

// dropAndCheckEveryThread runs in the re-executed helper process.
func dropAndCheckEveryThread(t *testing.T) {
	requireAllThreadsSyscall(t)
	requireSetPCap(t)

	release := pinThreads(t, helperThreads)
	defer release()

	keep := []uintptr{CapSetUID, CapSetGID, CapNetBindService}
	require.NoError(t, DropBoundingCaps(keep...))

	var want uint64
	for _, c := range keep {
		want |= 1 << c
	}

	sets, err := boundingSetPerThread()
	require.NoError(t, err)
	require.Greater(t, len(sets), helperThreads, "expected the pinned threads to be visible")

	for task, got := range sets {
		assert.Equal(t, want, got,
			"thread %s kept %#016x, want %#016x", task, got, want)
	}
}

// requireAllThreadsSyscall skips the test when the runtime cannot apply a
// syscall to every thread, which is the case in binaries linked against cgo.
// PR_CAPBSET_READ is read-only, so probing with it changes nothing.
func requireAllThreadsSyscall(t *testing.T) {
	t.Helper()
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_READ, CapChown, 0); errno == syscall.ENOTSUP {
		t.Skip("AllThreadsSyscall is unsupported in this binary, so the bounding set cannot be made uniform")
	}
}

// requireSetPCap skips the test unless the process can drop from the bounding
// set at all.
func requireSetPCap(t *testing.T) {
	t.Helper()

	status, err := os.ReadFile("/proc/self/status")
	require.NoError(t, err)

	effective, err := parseCapField(string(status), "CapEff:")
	require.NoError(t, err)

	if effective&(1<<CapSetPCap) == 0 {
		t.Skip("CAP_SETPCAP is not held, so PR_CAPBSET_DROP would fail with EPERM")
	}
}

// pinThreads starts n goroutines locked to their own OS threads and returns a
// function that lets them exit. The threads exist for as long as the returned
// function has not been called.
func pinThreads(t *testing.T, n int) func() {
	t.Helper()

	var started, done sync.WaitGroup
	started.Add(n)
	done.Add(n)
	stop := make(chan struct{})

	for range n {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			started.Done()
			<-stop
			done.Done()
		}()
	}
	started.Wait()

	return func() {
		close(stop)
		done.Wait()
	}
}

// boundingSetPerThread reads CapBnd for every thread of the current process,
// keyed by thread id.
func boundingSetPerThread() (map[string]uint64, error) {
	tasks, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil {
		return nil, err
	}
	if len(tasks) == 0 {
		return nil, fmt.Errorf("no threads found under /proc/self/task")
	}

	sets := make(map[string]uint64, len(tasks))
	for _, path := range tasks {
		status, err := os.ReadFile(path)
		if err != nil {
			// A thread can exit between the glob and the read.
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		set, err := parseCapField(string(status), "CapBnd:")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		sets[filepath.Base(filepath.Dir(path))] = set
	}
	return sets, nil
}

// parseCapField extracts a hexadecimal capability mask, such as CapBnd or
// CapEff, from the contents of a proc status file.
func parseCapField(status, field string) (uint64, error) {
	for line := range strings.SplitSeq(status, "\n") {
		value, ok := strings.CutPrefix(line, field)
		if !ok {
			continue
		}
		return strconv.ParseUint(strings.TrimSpace(value), 16, 64)
	}
	return 0, fmt.Errorf("no %s field", strings.TrimSuffix(field, ":"))
}
