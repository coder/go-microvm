// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package harden

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Linux capability constants.
const (
	CapChown          uintptr = 0
	CapDACOverride    uintptr = 1
	CapDACReadSearch  uintptr = 2
	CapFowner         uintptr = 3
	CapFsetid         uintptr = 4
	CapKill           uintptr = 5
	CapSetGID         uintptr = 6
	CapSetUID         uintptr = 7
	CapSetPCap        uintptr = 8
	CapNetBindService uintptr = 10
	CapNetRaw         uintptr = 13
	CapSysChroot      uintptr = 18
	CapMknod          uintptr = 27
	CapAuditWrite     uintptr = 29
	CapSetFCap        uintptr = 31
)

// capLastCap reads the highest valid capability number from
// /proc/sys/kernel/cap_last_cap. Falls back to 41 (CAP_CHECKPOINT_RESTORE,
// the highest cap on Linux 6.x kernels) if the file is unreadable.
func capLastCap() uintptr {
	data, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return 41
	}
	n, err := parseCapLastCap(string(data))
	if err != nil {
		return 41
	}
	return n
}

// parseCapLastCap parses the content of /proc/sys/kernel/cap_last_cap.
func parseCapLastCap(content string) (uintptr, error) {
	n, err := strconv.Atoi(strings.TrimSpace(content))
	if err != nil {
		return 0, fmt.Errorf("parsing cap_last_cap: %w", err)
	}
	return uintptr(n), nil
}

// DropBoundingCaps drops all capabilities from the bounding set except
// those listed in keep. This limits what capabilities child processes
// can acquire even through setuid binaries or file capabilities.
//
// Call this as the last privileged operation before starting the
// workload — all mounts, network config, and chown calls must be
// complete before caps are dropped.
func DropBoundingCaps(keep ...uintptr) error {
	keepSet := make(map[uintptr]struct{}, len(keep))
	for _, c := range keep {
		keepSet[c] = struct{}{}
	}

	last := capLastCap()
	for cap := uintptr(0); cap <= last; cap++ {
		if _, ok := keepSet[cap]; ok {
			continue
		}
		if err := capBSetDrop(cap); err != nil {
			return fmt.Errorf("dropping cap %d: %w", cap, err)
		}
	}
	return nil
}

// capBSetDrop removes a single capability from the bounding set of every thread
// in the process.
//
// prctl(PR_CAPBSET_DROP) acts on the calling thread alone, and the Go runtime
// multiplexes goroutines across threads, so calling it directly leaves the
// process with a mixture of bounding sets: whichever thread happened to run this
// loses the capability and every other thread keeps it. A child process inherits
// the bounding set of the thread that forked it, so with a plain prctl the
// hardening applies to some descendants and not others, at random. That is worse
// than not hardening at all, because the result is both insecure and
// nondeterministic: processes that need a dropped capability fail intermittently.
//
// AllThreadsSyscall applies the prctl to every thread, and threads created later
// inherit the bounding set of their creator, so the process stays uniform. It is
// unsupported in binaries linked against cgo, where the runtime cannot enumerate
// threads it did not create; there the per-thread call is the only option, so
// this falls back to it rather than refusing to harden at all.
func capBSetDrop(cap uintptr) error {
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, cap, 0); errno != 0 {
		if errno != syscall.ENOTSUP {
			return fmt.Errorf("prctl(PR_CAPBSET_DROP, %d) on all threads: %w", cap, errno)
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, cap, 0, 0, 0); err != nil {
			return fmt.Errorf("prctl(PR_CAPBSET_DROP, %d): %w", cap, err)
		}
	}
	return nil
}

// SetNoNewPrivs sets the PR_SET_NO_NEW_PRIVS bit on the calling
// process. Once set, the process and its children cannot gain new
// privileges through execve (setuid, file capabilities, etc.).
// This is irreversible for the calling process.
func SetNoNewPrivs() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	return nil
}

// keepSetContains reports whether cap is in the given keep set.
func keepSetContains(keep []uintptr, cap uintptr) bool {
	for _, k := range keep {
		if k == cap {
			return true
		}
	}
	return false
}
