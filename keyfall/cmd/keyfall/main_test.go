package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	t0  = "2027-01-15T08:00:00Z" // start of epoch 0 in these tests (1h epochs)
	tE2 = "2027-01-15T10:30:00Z" // inside epoch 2
	tE7 = "2027-01-15T15:00:00Z" // start of epoch 7
)

// TestMain lets tests run the command as a separate process: with
// KEYFALL_TEST_RUN_MAIN=1 the test binary behaves like the keyfall binary.
func TestMain(m *testing.M) {
	if os.Getenv("KEYFALL_TEST_RUN_MAIN") == "1" {
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

type cli struct {
	t   *testing.T
	dir string
}

type result struct {
	code           int
	stdout, stderr string
}

func newCLI(t *testing.T) *cli {
	return &cli{t: t, dir: t.TempDir()}
}

func (c *cli) path(name string) string { return filepath.Join(c.dir, name) }

// run executes a command. Arguments beginning with "@" are file names inside
// the test directory.
func (c *cli) run(stdin string, args ...string) result {
	c.t.Helper()
	for i, a := range args {
		if strings.HasPrefix(a, "@") {
			args[i] = c.path(a[1:])
		}
	}
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return result{code, out.String(), errb.String()}
}

func (c *cli) ok(stdin string, args ...string) result {
	c.t.Helper()
	r := c.run(stdin, args...)
	if r.code != 0 {
		c.t.Fatalf("keyfall %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), r.code, r.stdout, r.stderr)
	}
	return r
}

// fail requires a non-zero exit and that stderr mentions want.
func (c *cli) fail(want string, stdin string, args ...string) result {
	c.t.Helper()
	r := c.run(stdin, args...)
	if r.code == 0 {
		c.t.Fatalf("keyfall %s: unexpectedly succeeded\nstdout: %s", strings.Join(args, " "), r.stdout)
	}
	if !strings.Contains(r.stderr, want) {
		c.t.Fatalf("keyfall %s: stderr %q does not mention %q", strings.Join(args, " "), r.stderr, want)
	}
	return r
}

func (c *cli) write(name, content string) {
	c.t.Helper()
	if err := os.WriteFile(c.path(name), []byte(content), 0o644); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cli) read(name string) string {
	c.t.Helper()
	b, err := os.ReadFile(c.path(name))
	if err != nil {
		c.t.Fatal(err)
	}
	return string(b)
}

func (c *cli) exists(name string) bool {
	_, err := os.Stat(c.path(name))
	return err == nil
}

// files lists the test directory, to catch stray temporary files.
func (c *cli) files() []string {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		c.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func (c *cli) keygen(name string, extra ...string) string {
	c.t.Helper()
	args := append([]string{"keygen", "-state", "@" + name + ".state", "-bundle", "@" + name + ".bundle", "-identity", "@" + name + ".id",
		"-depth", "4", "-epoch", "1h", "-start", t0}, extra...)
	c.ok("", args...)
	return strings.TrimSpace(c.ok("", "fingerprint", "@"+name+".bundle").stdout)
}

func TestEndToEnd(t *testing.T) {
	for _, suite := range []string{"hybrid", "cnsa2"} {
		t.Run(suite, func(t *testing.T) {
			c := newCLI(t)
			aliceFP := c.keygen("alice", "-suite", suite)
			bobFP := c.keygen("bob", "-suite", suite)
			if aliceFP == bobFP || len(aliceFP) < 64 {
				t.Fatalf("fingerprints: %q %q", aliceFP, bobFP)
			}
			// Every file of an identity reports the same fingerprint.
			for _, f := range []string{"@alice.state", "@alice.id", "@alice.bundle"} {
				if got := strings.TrimSpace(c.ok("", "fingerprint", f).stdout); got != aliceFP {
					t.Fatalf("fingerprint of %s = %s", f, got)
				}
			}
			if fi, _ := os.Stat(c.path("alice.state")); fi.Mode().Perm() != 0o600 {
				t.Fatalf("state file mode %v", fi.Mode())
			}

			c.write("msg.txt", "the quick brown fox")
			c.ok("", "card", "-bundle", "@alice.bundle", "-out", "@alice.card", "-now", tE2)
			if got := strings.TrimSpace(c.ok("", "fingerprint", "@alice.card").stdout); got != aliceFP {
				t.Fatal("card fingerprint")
			}

			// Signed envelope from Bob to Alice, pinned.
			c.ok("", "seal", "-to", "@alice.card", "-pin", aliceFP, "-sign", "@bob.state", "-in", "@msg.txt", "-out", "@msg.kf", "-now", tE2)
			r := c.ok("", "inspect", "@msg.kf")
			for _, want := range []string{"type:         envelope", "epoch:        2", "signed:       true", aliceFP} {
				if !strings.Contains(r.stdout, want) {
					t.Fatalf("inspect output lacks %q:\n%s", want, r.stdout)
				}
			}
			r = c.ok("", "open", "-state", "@alice.state", "-from", "@bob.id", "-in", "@msg.kf", "-out", "@out.txt")
			if c.read("out.txt") != "the quick brown fox" {
				t.Fatal("plaintext mismatch")
			}
			if !strings.Contains(r.stderr, "signed by trusted sender "+bobFP) {
				t.Fatalf("open stderr: %s", r.stderr)
			}
			if fi, _ := os.Stat(c.path("out.txt")); fi.Mode().Perm() != 0o600 {
				t.Fatalf("plaintext file mode %v", fi.Mode())
			}

			// Without -from the sender is reported but flagged as unchecked.
			r = c.ok("", "open", "-state", "@alice.state", "-in", "@msg.kf", "-out", "@out2.txt")
			if !strings.Contains(r.stderr, bobFP) || !strings.Contains(r.stderr, "not checked") {
				t.Fatalf("open stderr: %s", r.stderr)
			}

			// A sender Alice does not trust is refused and no plaintext appears.
			c.fail("not trusted", "", "open", "-state", "@alice.state", "-from", "@alice.id", "-in", "@msg.kf", "-out", "@nope.txt")
			if c.exists("nope.txt") {
				t.Fatal("plaintext written for an untrusted sender")
			}

			// Bob, who is not the recipient, cannot open it.
			c.fail("different identity", "", "open", "-state", "@bob.state", "-in", "@msg.kf", "-out", "@nope.txt")

			// Unsigned envelope through stdin/stdout, sealed straight from the bundle.
			r = c.ok("piped message", "seal", "-to", "@alice.bundle", "-pin", aliceFP, "-out", "-", "-now", tE2)
			c.write("piped.kf", r.stdout)
			r = c.ok(r.stdout, "open", "-state", "@alice.state", "-out", "@piped.txt")
			if c.read("piped.txt") != "piped message" || !strings.Contains(r.stderr, "NOT signed") {
				t.Fatalf("piped round trip: %q / %s", c.read("piped.txt"), r.stderr)
			}
			c.fail("not signed", "", "open", "-state", "@alice.state", "-require-signed", "-in", "@piped.kf", "-out", "@nope.txt")
			c.fail("not signed", "", "open", "-state", "@alice.state", "-from", "@bob.id", "-in", "@piped.kf", "-out", "@nope.txt")

			// Status, then shredding.
			r = c.ok("", "status", "-state", "@alice.state", "-now", tE7)
			if !strings.Contains(r.stdout, "current:      epoch 7") || !strings.Contains(r.stdout, "live epochs:  16 of 16 (0 shredded)") {
				t.Fatalf("status:\n%s", r.stdout)
			}
			before := c.read("alice.state")
			r = c.ok("", "advance", "-state", "@alice.state", "-retain", "2", "-now", tE7, "-dry-run")
			if !strings.Contains(r.stdout, "would shred 5 epoch(s) in [0, 5)") || c.read("alice.state") != before {
				t.Fatalf("dry run changed something or misreported:\n%s", r.stdout)
			}
			// The envelope is still readable after a dry run.
			c.ok("", "open", "-state", "@alice.state", "-in", "@msg.kf", "-out", "@out3.txt")

			r = c.ok("", "advance", "-state", "@alice.state", "-retain", "2", "-now", tE7)
			if !strings.Contains(r.stdout, "shredded 5 epoch(s) in [0, 5)") || c.read("alice.state") == before {
				t.Fatalf("advance:\n%s", r.stdout)
			}
			c.fail("shredded", "", "open", "-state", "@alice.state", "-from", "@bob.id", "-in", "@msg.kf", "-out", "@after.txt")
			if c.exists("after.txt") {
				t.Fatal("plaintext written from a shredded epoch")
			}
			r = c.ok("", "status", "-state", "@alice.state", "-now", tE7)
			if !strings.Contains(r.stdout, "live epochs:  11 of 16 (5 shredded)") || !strings.Contains(r.stdout, "[5, 16)") {
				t.Fatalf("status after advance:\n%s", r.stdout)
			}
			// Advancing again is a no-op; advancing never un-shreds.
			r = c.ok("", "advance", "-state", "@alice.state", "-retain", "6", "-now", tE7)
			if !strings.Contains(r.stdout, "nothing to shred") {
				t.Fatalf("second advance:\n%s", r.stdout)
			}
			r = c.fail("shredded", "", "open", "-state", "@alice.state", "-in", "@msg.kf", "-out", "@after.txt")
			if r.code != 1 || r.stderr != "keyfall open: the keys for this epoch have been shredded\n" {
				t.Fatalf("open of a shredded epoch: %+v", r)
			}

			// A later epoch still works, and an explicit range can be shredded.
			c.ok("later", "seal", "-to", "@alice.bundle", "-pin", aliceFP, "-out", "@later.kf", "-now", tE7)
			c.ok("", "open", "-state", "@alice.state", "-in", "@later.kf", "-out", "@later.txt")
			r = c.ok("", "shred", "-state", "@alice.state", "-first", "7", "-end", "9")
			if !strings.Contains(r.stdout, "shredded 2 epoch(s) in [7, 9)") {
				t.Fatalf("shred:\n%s", r.stdout)
			}
			c.fail("shredded", "", "open", "-state", "@alice.state", "-in", "@later.kf", "-out", "@later2.txt")
			r = c.ok("", "inspect", "@alice.state")
			if !strings.Contains(r.stdout, "[5, 7)") || !strings.Contains(r.stdout, "[9, 16)") || !strings.Contains(r.stdout, "KEEP SECRET") {
				t.Fatalf("inspect state:\n%s", r.stdout)
			}

			// Inspect the public files.
			for file, typ := range map[string]string{"@alice.id": "identity", "@alice.card": "epoch card", "@alice.bundle": "key bundle"} {
				if r := c.ok("", "inspect", file); !strings.Contains(r.stdout, "type:         "+typ) || !strings.Contains(r.stdout, aliceFP) {
					t.Fatalf("inspect %s:\n%s", file, r.stdout)
				}
			}

			// No temporary, lock or leftover files anywhere.
			for _, f := range c.files() {
				if strings.Contains(f, ".tmp-") || strings.HasSuffix(f, ".lock") || strings.HasSuffix(f, ".new") || strings.HasSuffix(f, ".old") {
					t.Fatalf("stray file %s", f)
				}
			}
		})
	}
}

func TestSealSafetyChecks(t *testing.T) {
	c := newCLI(t)
	aliceFP := c.keygen("alice")
	c.keygen("bob")
	c.write("msg.txt", "m")
	c.ok("", "card", "-bundle", "@alice.bundle", "-out", "@e2.card", "-now", tE2)

	// Wrong pin.
	c.fail("does not match -pin", "", "seal", "-to", "@e2.card", "-pin", strings.Repeat("0", 64), "-in", "@msg.txt", "-out", "@x.kf", "-now", tE2)
	// The pin is case-insensitive.
	c.ok("", "seal", "-to", "@e2.card", "-pin", strings.ToUpper(aliceFP), "-in", "@msg.txt", "-out", "@x.kf", "-now", tE2)
	// No pin: allowed, with a warning.
	if r := c.ok("", "seal", "-to", "@e2.card", "-in", "@msg.txt", "-out", "@x.kf", "-now", tE2); !strings.Contains(r.stderr, "not pinned") {
		t.Fatalf("missing pin warning: %s", r.stderr)
	}
	// A stale card is refused rather than sealing to an epoch that may
	// already be shredded.
	c.fail("card for epoch 2", "", "seal", "-to", "@e2.card", "-pin", aliceFP, "-in", "@msg.txt", "-out", "@stale.kf", "-now", tE7)
	if c.exists("stale.kf") {
		t.Fatal("envelope written with a stale card")
	}
	// ...unless that epoch is asked for explicitly.
	c.ok("", "seal", "-to", "@e2.card", "-pin", aliceFP, "-epoch", "2", "-in", "@msg.txt", "-out", "@explicit.kf", "-now", tE7)
	// Before and after the identity's schedule.
	c.fail("not yet valid", "", "seal", "-to", "@alice.bundle", "-in", "@msg.txt", "-out", "@x2.kf", "-now", "2027-01-15T07:59:59Z")
	c.fail("no epochs left", "", "seal", "-to", "@alice.bundle", "-in", "@msg.txt", "-out", "@x2.kf", "-now", "2027-01-16T00:00:00Z")
	c.fail("outside the identity's schedule", "", "seal", "-to", "@alice.bundle", "-epoch", "16", "-in", "@msg.txt", "-out", "@x2.kf")
	// Not a card or bundle.
	c.fail("neither an epoch card nor a key bundle", "", "seal", "-to", "@alice.id", "-in", "@msg.txt", "-out", "@x2.kf", "-now", tE2)
	c.fail("neither an epoch card nor a key bundle", "", "seal", "-to", "@msg.txt", "-in", "@msg.txt", "-out", "@x2.kf", "-now", tE2)
	// A tampered card.
	card := []byte(c.read("e2.card"))
	card[len(card)-1] ^= 1
	c.write("bad.card", string(card))
	c.fail("not committed", "", "seal", "-to", "@bad.card", "-in", "@msg.txt", "-out", "@x2.kf", "-now", tE2)
	// A missing input file leaves no output.
	c.fail("no such file", "", "seal", "-to", "@e2.card", "-in", "@missing.txt", "-out", "@x2.kf", "-now", tE2)
	if c.exists("x2.kf") {
		t.Fatal("output created despite errors")
	}
	// Mixed suites.
	c.keygen("carol", "-suite", "cnsa2")
	c.fail("different suites", "", "seal", "-to", "@e2.card", "-sign", "@carol.state", "-in", "@msg.txt", "-out", "@x2.kf", "-now", tE2)
}

func TestOpenSafetyChecks(t *testing.T) {
	c := newCLI(t)
	aliceFP := c.keygen("alice")
	c.write("msg.txt", strings.Repeat("0123456789abcdef", 10000)) // 160 kB, three frames
	c.ok("", "seal", "-to", "@alice.bundle", "-pin", aliceFP, "-in", "@msg.txt", "-out", "@msg.kf", "-now", tE2)
	env := []byte(c.read("msg.kf"))

	// An existing output file survives a failed open untouched.
	c.write("out.txt", "previous contents")
	trunc := env[:len(env)-10]
	c.write("trunc.kf", string(trunc))
	c.fail("truncated", "", "open", "-state", "@alice.state", "-in", "@trunc.kf", "-out", "@out.txt")
	if c.read("out.txt") != "previous contents" {
		t.Fatal("failed open modified the output file")
	}
	// Corruption in the last frame: the first two frames decrypt, yet no
	// plaintext is released.
	bad := bytes.Clone(env)
	bad[len(bad)-5] ^= 1
	c.write("bad.kf", string(bad))
	c.fail("authentication failed", "", "open", "-state", "@alice.state", "-in", "@bad.kf", "-out", "@fresh.txt")
	if c.exists("fresh.txt") {
		t.Fatal("partial plaintext released")
	}
	for _, f := range c.files() {
		if strings.Contains(f, ".tmp-") {
			t.Fatalf("temporary plaintext left behind: %s", f)
		}
	}
	// Plaintext is never streamed to standard output.
	c.fail("-out must be a file", "", "open", "-state", "@alice.state", "-in", "@msg.kf", "-out", "-")

	// -max-future.
	c.ok("", "seal", "-to", "@alice.bundle", "-epoch", "9", "-in", "@msg.txt", "-out", "@future.kf")
	c.fail("more than 1 epoch(s) after the current epoch 7", "", "open", "-state", "@alice.state", "-max-future", "1", "-now", tE7, "-in", "@future.kf", "-out", "@f.txt")
	c.ok("", "open", "-state", "@alice.state", "-max-future", "2", "-now", tE7, "-in", "@future.kf", "-out", "@f.txt")
	c.ok("", "open", "-state", "@alice.state", "-in", "@future.kf", "-out", "@f.txt")

	// Not an envelope / not a state.
	c.fail("not an envelope", "", "open", "-state", "@alice.state", "-in", "@msg.txt", "-out", "@f2.txt")
	c.fail("not a state file", "", "open", "-state", "@alice.bundle", "-in", "@msg.kf", "-out", "@f2.txt")
	c.fail("does not contain a Keyfall identity", "", "open", "-state", "@alice.state", "-from", "@msg.txt", "-in", "@msg.kf", "-out", "@f2.txt")
}

func TestKeygenAndStateSafety(t *testing.T) {
	c := newCLI(t)
	c.keygen("alice")
	state := c.read("alice.state")

	// Never overwrite an existing identity.
	for _, args := range [][]string{
		{"keygen", "-state", "@alice.state", "-bundle", "@new.bundle"},
		{"keygen", "-state", "@new.state", "-bundle", "@alice.bundle"},
		{"keygen", "-state", "@new.state", "-bundle", "@new.bundle", "-identity", "@alice.id"},
	} {
		c.fail("already exists", "", args...)
	}
	if c.read("alice.state") != state || c.exists("new.state") || c.exists("new.bundle") {
		t.Fatal("keygen overwrote or left files behind")
	}

	// Parameter validation.
	if r := c.fail("depth", "", "keygen", "-state", "@n.state", "-bundle", "@n.bundle", "-depth", "0"); r.code != 2 || strings.Contains(r.stderr, "keygen: keyfall:") {
		t.Fatalf("keygen -depth 0: %+v", r)
	}
	c.fail("depth", "", "keygen", "-state", "@n.state", "-bundle", "@n.bundle", "-depth", "17")
	c.fail("-epoch", "", "keygen", "-state", "@n.state", "-bundle", "@n.bundle", "-epoch", "1500ms")
	c.fail("-epoch", "", "keygen", "-state", "@n.state", "-bundle", "@n.bundle", "-epoch", "0s")
	c.fail("unknown suite", "", "keygen", "-state", "@n.state", "-bundle", "@n.bundle", "-suite", "rsa")
	c.fail("-start", "", "keygen", "-state", "@n.state", "-bundle", "@n.bundle", "-start", "yesterday")
	c.fail("required", "", "keygen", "-state", "@n.state")
	if c.exists("n.state") || c.exists("n.bundle") {
		t.Fatal("failed keygen left files behind")
	}

	// The default start is aligned to the epoch.
	r := c.ok("", "keygen", "-state", "@d.state", "-bundle", "@d.bundle", "-depth", "2", "-epoch", "24h", "-now", "2027-03-04T17:45:12Z")
	if !strings.Contains(r.stdout, "valid:        2027-03-04T00:00:00Z to 2027-03-08T00:00:00Z") {
		t.Fatalf("default start not aligned:\n%s", r.stdout)
	}

	// A locked state cannot be advanced, and stays unchanged.
	if err := os.WriteFile(c.path("alice.state.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c.fail("locked", "", "advance", "-state", "@alice.state", "-retain", "0", "-now", tE7)
	if c.read("alice.state") != state {
		t.Fatal("locked state changed")
	}
	os.Remove(c.path("alice.state.lock"))

	// advance before the identity is valid and after it has expired.
	if r := c.ok("", "advance", "-state", "@alice.state", "-retain", "0", "-now", "2026-01-01T00:00:00Z"); !strings.Contains(r.stdout, "nothing to shred") {
		t.Fatalf("advance before start:\n%s", r.stdout)
	}
	// The retention window keeps moving after the identity has expired. The
	// identity ends at 2027-01-16T00:00:00Z; two hours later the clock is in
	// what would be epoch 18, so with three epochs retained only epoch 15 is
	// still inside the window.
	if r := c.ok("", "advance", "-state", "@alice.state", "-retain", "3", "-now", "2027-01-16T02:00:00Z", "-dry-run"); !strings.Contains(r.stdout, "would shred 15 epoch(s) in [0, 15)") {
		t.Fatalf("dry-run advance after expiry:\n%s", r.stdout)
	}
	if r := c.ok("", "advance", "-state", "@alice.state", "-retain", "3", "-now", "2027-01-16T02:00:00Z"); !strings.Contains(r.stdout, "shredded 15 epoch(s) in [0, 15)") {
		t.Fatalf("advance after expiry:\n%s", r.stdout)
	}
	// One hour on, the last epoch has left the window as well; and long after
	// the end nothing is left, whatever the window.
	if r := c.ok("", "advance", "-state", "@alice.state", "-retain", "3", "-now", "2027-01-16T03:00:00Z"); !strings.Contains(r.stdout, "shredded 1 epoch(s) in [0, 16)") {
		t.Fatalf("final advance:\n%s", r.stdout)
	}
	if r := c.ok("", "advance", "-state", "@alice.state", "-retain", "3", "-now", "2030-01-01T00:00:00Z"); !strings.Contains(r.stdout, "nothing to shred") {
		t.Fatalf("advance long after expiry:\n%s", r.stdout)
	}
	if r := c.ok("", "status", "-state", "@alice.state", "-now", tE7); !strings.Contains(r.stdout, "live epochs:  0 of 16 (16 shredded)") {
		t.Fatalf("status after full shred:\n%s", r.stdout)
	}

	// Argument validation of advance and shred.
	c.fail("required", "", "advance", "-state", "@alice.state")
	c.fail("required", "", "shred", "-state", "@alice.state", "-first", "3")
	c.fail("first <= end", "", "shred", "-state", "@alice.state", "-first", "5", "-end", "3")
}

func TestUsage(t *testing.T) {
	c := newCLI(t)
	if r := c.run(""); r.code != 2 || !strings.Contains(r.stderr, "Usage:") {
		t.Fatalf("no arguments: %+v", r)
	}
	if r := c.run("", "frobnicate"); r.code != 2 || !strings.Contains(r.stderr, "unknown command") {
		t.Fatalf("unknown command: %+v", r)
	}
	if r := c.run("", "help"); r.code != 0 || !strings.Contains(r.stdout, "Usage:") {
		t.Fatalf("help: %+v", r)
	}
	if r := c.run("", "version"); r.code != 0 || !strings.HasPrefix(r.stdout, "keyfall ") {
		t.Fatalf("version: %+v", r)
	}
	if r := c.run("", "seal", "-h"); r.code != 0 || !strings.Contains(r.stderr, "-pin") {
		t.Fatalf("seal -h: %+v", r)
	}
	if r := c.run("", "seal", "-no-such-flag"); r.code != 2 {
		t.Fatalf("bad flag: %+v", r)
	}
	if r := c.run("", "status", "-state", "x", "extra"); r.code != 2 {
		t.Fatalf("extra positional: %+v", r)
	}
	if r := c.run("", "inspect"); r.code != 2 {
		t.Fatalf("inspect without a file: %+v", r)
	}
	if r := c.run("", "inspect", "@missing"); r.code != 1 {
		t.Fatalf("inspect of a missing file: %+v", r)
	}
	c.write("junk", "this is not a keyfall file")
	c.fail("not a Keyfall file", "", "inspect", "@junk")
	c.fail("does not contain a Keyfall identity", "", "fingerprint", "@junk")
	c.fail("-now", "", "status", "-state", "x", "-now", "tomorrow")
}

// TestShredReportedAfterPersist checks that "shredded" is printed only once
// the new state is on disk: a failed update must not claim a shred.
func TestShredReportedAfterPersist(t *testing.T) {
	c := newCLI(t)
	c.keygen("alice")
	state := c.read("alice.state")
	// The update fails after the shred was computed in memory: the name of
	// its temporary file is taken by a directory that cannot be removed.
	if err := os.MkdirAll(c.path("alice.state.new/occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"advance", "-state", "@alice.state", "-retain", "0", "-now", tE7},
		{"shred", "-state", "@alice.state", "-first", "0", "-end", "5"},
	} {
		r := c.run("", args...)
		if r.code != 1 || strings.Contains(r.stdout, "shredded") {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", args[0], r.code, r.stdout, r.stderr)
		}
		if c.read("alice.state") != state || c.exists("alice.state.lock") {
			t.Fatalf("%s: a failed update changed the state or left its lock", args[0])
		}
	}
	// The dry run reports what would happen and the real run then does it.
	os.RemoveAll(c.path("alice.state.new"))
	if r := c.ok("", "advance", "-state", "@alice.state", "-retain", "0", "-now", tE7); !strings.Contains(r.stdout, "shredded 7 epoch(s) in [0, 7)") {
		t.Fatalf("advance:\n%s", r.stdout)
	}
}

// TestKeygenLeavesNothingBehind checks that a keygen that fails part of the
// way removes what it created, in particular a state without its bundle.
func TestKeygenLeavesNothingBehind(t *testing.T) {
	c := newCLI(t)
	base := []string{"keygen", "-depth", "2", "-epoch", "1h", "-start", t0}
	cases := map[string][]string{
		"identity cannot be written": {"-state", "@k.state", "-bundle", "@k.bundle", "-identity", "@missing/k.id"},
		"state cannot be written":    {"-state", "@missing/k.state", "-bundle", "@k.bundle", "-identity", "@k.id"},
		"bundle cannot be written":   {"-state", "@k.state", "-bundle", "@missing/k.bundle", "-identity", "@k.id"},
		"state and bundle collide":   {"-state", "@k.same", "-bundle", "@k.same"},
	}
	for name, extra := range cases {
		if r := c.run("", append(append([]string{}, base...), extra...)...); r.code != 1 {
			t.Fatalf("%s: exit %d, stderr %q", name, r.code, r.stderr)
		}
		if files := c.files(); len(files) != 0 {
			t.Fatalf("%s: failed keygen left %v behind", name, files)
		}
	}
}

// TestMaxFutureLimits checks -max-future at its edges, including a value so
// large that adding it to the current epoch would overflow.
func TestMaxFutureLimits(t *testing.T) {
	c := newCLI(t)
	fp := c.keygen("alice")
	c.write("msg", "future")
	c.ok("", "seal", "-to", "@alice.bundle", "-pin", fp, "-in", "@msg", "-out", "@msg.kf", "-now", tE7)
	open := func(maxFuture, now string) result {
		os.Remove(c.path("out"))
		return c.run("", "open", "-state", "@alice.state", "-in", "@msg.kf", "-out", "@out", "-max-future", maxFuture, "-now", now)
	}
	for _, ok := range [][2]string{{"0", tE7}, {"5", tE2}, {"9223372036854775807", tE2}, {"9223372036854775807", tE7}, {"8", "2026-01-01T00:00:00Z"}} {
		if r := open(ok[0], ok[1]); r.code != 0 {
			t.Errorf("-max-future %s at %s: exit %d, stderr %q", ok[0], ok[1], r.code, r.stderr)
		}
	}
	for _, bad := range [][2]string{{"4", tE2}, {"0", tE2}, {"7", "2026-01-01T00:00:00Z"}} {
		if r := open(bad[0], bad[1]); r.code != 1 || !strings.Contains(r.stderr, "more than") || c.exists("out") {
			t.Errorf("-max-future %s at %s: exit %d, stderr %q", bad[0], bad[1], r.code, r.stderr)
		}
	}
}

// TestLongScheduleDisplay checks that times are printed correctly for
// schedules longer than a time.Duration can hold (about 292 years).
func TestLongScheduleDisplay(t *testing.T) {
	c := newCLI(t)
	c.ok("", "keygen", "-state", "@long.state", "-bundle", "@long.bundle", "-depth", "4", "-epoch", "170000h", "-start", t0)
	const end = "2337-05-03T16:00:00Z" // 16 x 170000 h after the start
	status := c.ok("", "status", "-state", "@long.state", "-now", t0).stdout
	for _, want := range []string{"to " + end + "\n", "[0, 16)  " + t0 + " to " + end} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	dry := c.ok("", "shred", "-state", "@long.state", "-first", "15", "-end", "16", "-dry-run").stdout
	if want := "would shred 1 epoch(s) in [15, 16), covering 2317-12-11T08:00:00Z to " + end; !strings.Contains(dry, want) {
		t.Errorf("dry run lacks %q:\n%s", want, dry)
	}
}
