package keyfall

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// This file persists a State in a file. The goal is that after UpdateStateFile
// returns, the previous state — which may hold keys that were just shredded —
// is no longer reachable through the file system, and that a crash at any
// point leaves a complete, valid state at the state path.
//
// Overwriting a file does not guarantee that the storage medium forgets the
// old bytes (SSDs, journaling and copy-on-write file systems, snapshots and
// backups all keep copies). Deployments that depend on shredding must keep
// the state on storage whose erasure they control. See docs/SECURITY.md.

// Names next to the state file that belong to this package. Anything found
// under the last two is destroyed by the next update.
const (
	lockSuffix = ".lock"
	tmpSuffix  = ".new"
	oldSuffix  = ".old"
)

// testHookStateOpened, if not nil, is called by LoadStateFile after it has
// opened the state file and before it reads it, so that a test can interleave
// an update.
var testHookStateOpened func()

// CreateStateFile writes a new state file. It fails if the file exists.
func CreateStateFile(path string, st *State) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	data := st.Marshal()
	defer clear(data)
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// LoadStateFile reads a state file without locking it. Use it for read-only
// operations such as opening envelopes.
func LoadStateFile(path string) (*State, error) {
	// An update switches to a new file and then overwrites the old one, so a
	// reader that opened the old file just before the switch can see it
	// partly overwritten. That is not corruption: when a read does not parse
	// and the path names a different file by then, read again.
	const attempts = 5
	for i := 1; ; i++ {
		st, replaced, err := loadStateOnce(path)
		if err == nil || !replaced || i == attempts {
			return st, err
		}
	}
}

// loadStateOnce reads and parses the state file. When that fails, replaced
// reports whether the file at path was replaced in the meantime.
func loadStateOnce(path string) (st *State, replaced bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if testHookStateOpened != nil {
		testHookStateOpened()
	}
	// One allocation of the right size, so that no partial copy of the
	// secrets is left behind in a buffer that was grown and abandoned.
	buf := bytes.NewBuffer(make([]byte, 0, opened.Size()+bytes.MinRead))
	_, err = buf.ReadFrom(f)
	defer clear(buf.Bytes())
	if err != nil {
		return nil, false, err
	}
	st, err = ParseState(buf.Bytes())
	if err != nil {
		current, statErr := os.Stat(path)
		return nil, statErr == nil && !os.SameFile(opened, current), err
	}
	return st, false, nil
}

// UpdateStateFile loads the state under an exclusive lock, calls fn, and, if
// fn returns nil, atomically replaces the file with the modified state and
// makes a best effort to overwrite the previous contents.
//
// The lock is a lock file next to the state file. If a previous update
// crashed, the lock file remains and must be removed by the operator after
// checking that no update is running.
func UpdateStateFile(path string, fn func(*State) error) error {
	// Work on the file itself, not on a symbolic link to it. The update
	// replaces the file by renaming, which would otherwise replace the link
	// and strand the real file; and the lock must be the same whichever name
	// the file is reached by.
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	lockPath := path + lockSuffix
	lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: remove %s if no other keyfall process is running", ErrStateLocked, lockPath)
		}
		return err
	}
	lock.Close()
	defer os.Remove(lockPath)

	if err := finishCrashedUpdate(path); err != nil {
		return err
	}

	st, err := LoadStateFile(path)
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}
	return replaceStateFile(path, st)
}

// finishCrashedUpdate deals with the second name that replaceStateFile gives
// the previous state while it switches, in case an earlier update crashed
// before removing that name.
func finishCrashedUpdate(path string) error {
	oldPath := path + oldSuffix
	oldInfo, err := os.Stat(oldPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	curInfo, err := os.Stat(path)
	if err != nil {
		return err
	}
	if os.SameFile(oldInfo, curInfo) {
		// The crash came before the switch: the second name still refers to
		// the current state. Overwriting it would destroy the state, so only
		// the name is dropped.
		if err := os.Remove(oldPath); err != nil {
			return err
		}
		return syncDir(filepath.Dir(path))
	}
	// The crash came after the switch: this is the previous state, which may
	// hold keys that were meant to be destroyed.
	return wipeFile(oldPath)
}

// replaceStateFile installs st at path so that path always names a complete
// state, then overwrites the previous contents.
func replaceStateFile(path string, st *State) error {
	tmpPath, oldPath := path+tmpSuffix, path+oldSuffix
	dir := filepath.Dir(path)

	// 1. Write the new state to a temporary file and flush it.
	if err := wipeFile(tmpPath); err != nil {
		return err
	}
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	data := st.Marshal()
	defer clear(data)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		wipeFile(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		wipeFile(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		wipeFile(tmpPath)
		return err
	}

	// 2. Keep a handle on the old contents so they can be overwritten after
	//    the switch. Where hard links are available, also keep a second name
	//    for them, so that a crash between steps 3 and 4 leaves a file that
	//    the next update will find and overwrite (see finishCrashedUpdate,
	//    which also handles a crash between this step and the next).
	old, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		wipeFile(tmpPath)
		return err
	}
	linked := os.Link(path, oldPath) == nil

	// 3. Atomically switch to the new state.
	if err := os.Rename(tmpPath, path); err != nil {
		old.Close()
		wipeFile(tmpPath)
		if linked {
			os.Remove(oldPath)
		}
		return err
	}
	if err := syncDir(dir); err != nil {
		old.Close()
		return err
	}

	// 4. Overwrite the old contents, then drop their second name.
	if err := overwriteAndClose(old); err != nil {
		return err
	}
	if linked {
		if err := os.Remove(oldPath); err != nil {
			return err
		}
		return syncDir(dir)
	}
	return nil
}

// overwriteAndClose overwrites an open file with random bytes and flushes it.
func overwriteAndClose(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	if _, err := io.CopyN(f, rand.Reader, info.Size()); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// wipeFile overwrites a regular file with random bytes, flushes it and
// removes it. A missing file is not an error. Anything else found under the
// name, such as a symbolic link, is removed without being followed or
// written to.
func wipeFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	// Make sure the file that was opened is the one that was examined.
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		f.Close()
		return fmt.Errorf("keyfall: %s changed while it was being destroyed", path)
	}
	if err := overwriteAndClose(f); err != nil {
		return err
	}
	return os.Remove(path)
}

// syncDir flushes a directory so that renames and removals in it are durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	// Some file systems cannot sync a directory and say so; that is not
	// fatal. Any other failure is, because the caller is about to destroy
	// what the directory change replaced.
	if err := d.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		d.Close()
		return err
	}
	return d.Close()
}
