package window

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var panelDirName = regexp.MustCompile(`^window-([0-9]+)(?:-([0-9]+))?$`)

func stalePanelProfiles(base string) []string {
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	candidates := make(map[string]uint32)
	var stale []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		// These legacy directories were already claimed by an earlier cleanup.
		if suffix, ok := strings.CutPrefix(name, "retired-window-"); ok {
			if _, err := strconv.ParseUint(suffix, 10, 32); err == nil {
				stale = append(stale, name)
			}
			continue
		}
		m := panelDirName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		if m[2] == "" {
			// Older versions used a random suffix without an owner. Only
			// consider profiles Edge already initialized, never one starting up.
			if st, err := os.Lstat(filepath.Join(base, name, "Local State")); err == nil && st.Mode().IsRegular() {
				candidates[name] = 0
			}
			continue
		}
		pid, err := strconv.ParseUint(m[1], 10, 32)
		if err == nil && pid != 0 && pid != uint64(os.Getpid()) {
			candidates[name] = uint32(pid)
		}
	}
	if len(candidates) == 0 {
		return stale
	}
	// Take the snapshot AFTER discovering candidates. A concurrent panel
	// publishes its directory only after its owner process exists. PID reuse
	// can postpone cleanup but can never authorize it.
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return stale
	}
	defer windows.CloseHandle(snapshot)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	live := make(map[uint32]bool)
	edgeRunning := false
	for err = windows.Process32First(snapshot, &p); err == nil; err = windows.Process32Next(snapshot, &p) {
		live[p.ProcessID] = true
		if strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), "msedge.exe") {
			// Even Edge in another session can still own a legacy profile.
			edgeRunning = true
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return stale
	}
	for name, owner := range candidates {
		if (owner == 0 && !edgeRunning) || (owner != 0 && !live[owner]) {
			stale = append(stale, name)
		}
	}
	return stale
}

func removeStalePanelProfiles(base string, names []string) {
	root, err := os.OpenRoot(base)
	if err != nil {
		return
	}
	defer root.Close()
	for _, name := range names {
		if m := panelDirName.FindStringSubmatch(name); m != nil && m[2] == "" {
			// A partial removal might erase Local State before reaching a busy
			// file. Keep proof that the old profile was idle in its new name.
			retired := "retired-" + name
			if _, err := root.Lstat(retired); !errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err := root.Rename(name, retired); err != nil {
				continue
			}
			name = retired
		}
		// RemoveAll is confined to the cache root. A busy directory is
		// rediscovered on the next open, including after a partial removal.
		_ = root.RemoveAll(name)
	}
}
