//go:build unix

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestOutputModesRespectUmask checks that public output files get the mode
// the umask allows, and that decrypted output is always private.
func TestOutputModesRespectUmask(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077))
	mode := func(c *cli, name string) os.FileMode {
		info, err := os.Stat(c.path(name))
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	for _, tc := range []struct {
		umask          int
		public, secret os.FileMode
	}{{0o077, 0o600, 0o600}, {0o022, 0o644, 0o600}, {0o027, 0o640, 0o600}} {
		syscall.Umask(tc.umask)
		c := newCLI(t)
		fp := c.keygen("alice")
		c.write("msg", "mode")
		c.ok("", "card", "-bundle", "@alice.bundle", "-out", "@alice.card", "-now", tE2)
		c.ok("", "seal", "-to", "@alice.card", "-pin", fp, "-in", "@msg", "-out", "@msg.kf", "-now", tE2)
		c.ok("", "open", "-state", "@alice.state", "-in", "@msg.kf", "-out", "@out")
		for _, name := range []string{"alice.bundle", "alice.id", "alice.card", "msg.kf"} {
			if got := mode(c, name); got != tc.public {
				t.Errorf("umask %03o: %s has mode %v, want %v", tc.umask, name, got, tc.public)
			}
		}
		for _, name := range []string{"alice.state", "out"} {
			if got := mode(c, name); got != tc.secret {
				t.Errorf("umask %03o: %s has mode %v, want %v", tc.umask, name, got, tc.secret)
			}
		}
	}
}

// TestInterruptedOpenLeavesNoPlaintext interrupts "open" while it is part of
// the way through an envelope. The temporary file, which holds plaintext that
// has not been authenticated as a whole, must not be left behind.
func TestInterruptedOpenLeavesNoPlaintext(t *testing.T) {
	for _, tc := range []struct {
		sig  syscall.Signal
		code int
	}{{syscall.SIGINT, 130}, {syscall.SIGTERM, 143}} {
		c := newCLI(t)
		fp := c.keygen("alice")
		c.write("msg", strings.Repeat("plaintext ", 30_000)) // five frames
		c.ok("", "seal", "-to", "@alice.bundle", "-pin", fp, "-in", "@msg", "-out", "@msg.kf", "-now", tE2)
		envelope := []byte(c.read("msg.kf"))

		cmd := exec.Command(os.Args[0], "open", "-state", c.path("alice.state"), "-in", "-", "-out", c.path("out.bin"))
		cmd.Env = append(os.Environ(), "KEYFALL_TEST_RUN_MAIN=1")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// Deliver the header and the first frames, then stall.
		if _, err := stdin.Write(envelope[:200_000]); err != nil {
			t.Fatal(err)
		}
		temps := func() []string {
			m, _ := filepath.Glob(c.path(".out.bin.tmp-*"))
			return m
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			if m := temps(); len(m) == 1 {
				if info, err := os.Stat(m[0]); err == nil && info.Size() > 0 {
					break
				}
			}
			if time.Now().After(deadline) {
				cmd.Process.Kill()
				t.Fatal("open did not start writing its temporary file")
			}
			time.Sleep(5 * time.Millisecond)
		}

		if err := cmd.Process.Signal(tc.sig); err != nil {
			t.Fatal(err)
		}
		err = cmd.Wait()
		stdin.Close()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != tc.code {
			t.Errorf("%v: exit = %v, want status %d", tc.sig, err, tc.code)
		}
		if m := temps(); len(m) != 0 || c.exists("out.bin") {
			t.Errorf("%v: interrupted open left plaintext behind: %v", tc.sig, c.files())
		}
	}
}

// TestDeferSignals checks that a deferred signal neither ends the process
// nor gets lost.
func TestDeferSignals(t *testing.T) {
	restore := deferSignals()
	if restore() {
		t.Fatal("a signal was reported although none was sent")
	}

	restore = deferSignals()
	probe := make(chan os.Signal, 1)
	signal.Notify(probe, syscall.SIGTERM)
	defer signal.Stop(probe)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-probe:
	case <-time.After(10 * time.Second):
		t.Fatal("the signal did not arrive")
	}
	time.Sleep(50 * time.Millisecond) // both channels are served by one loop
	if !restore() {
		t.Fatal("a signal that arrived during the deferral was lost")
	}
}

// TestKeygenSyncsPublicFilesFirst checks that the bundle and the identity,
// and the directory entries that name them, are synced before the private
// state is created. After a crash there must never be a state whose bundle
// did not reach the disk: the bundle is the only copy of the public keys.
func TestKeygenSyncsPublicFilesFirst(t *testing.T) {
	c := newCLI(t)
	real := fsync
	defer func() { fsync = real }()
	keygen := func(name string) result {
		return c.run("", "keygen", "-depth", "2", "-epoch", "1h", "-start", t0,
			"-state", "@"+name+".state", "-bundle", "@"+name+".bundle", "-identity", "@"+name+".id")
	}

	synced := map[string]int{}
	fsync = func(f *os.File) error {
		if c.exists("k.state") {
			t.Errorf("%s was synced after the state had been created", f.Name())
		}
		synced[f.Name()]++
		return real(f)
	}
	if r := keygen("k"); r.code != 0 {
		t.Fatalf("keygen: %+v", r)
	}
	if synced[c.path("k.bundle")] != 1 || synced[c.path("k.id")] != 1 || synced[c.dir] != 2 || len(synced) != 3 {
		t.Fatalf("synced before the state was created: %v", synced)
	}

	// A failed sync is a failed keygen and leaves nothing behind, whether
	// it is a file or its directory that cannot be synced.
	for i, target := range []string{c.path("f0.bundle"), c.path("f1.id"), c.dir} {
		name := "f" + string(rune('0'+i))
		fsync = func(f *os.File) error {
			if f.Name() == target {
				return syscall.EIO
			}
			return real(f)
		}
		if r := keygen(name); r.code != 1 || !strings.Contains(r.stderr, "input/output error") {
			t.Fatalf("sync of %s fails: %+v", target, r)
		}
		for _, ext := range []string{".state", ".bundle", ".id"} {
			if c.exists(name + ext) {
				t.Fatalf("sync of %s fails: %s%s was left behind", target, name, ext)
			}
		}
	}

	// A file system that cannot sync a directory is tolerated.
	fsync = func(f *os.File) error {
		if f.Name() == c.dir {
			return syscall.ENOTSUP
		}
		return real(f)
	}
	if r := keygen("n"); r.code != 0 || !c.exists("n.state") || !c.exists("n.bundle") {
		t.Fatalf("directory sync not supported: %+v", r)
	}
}
