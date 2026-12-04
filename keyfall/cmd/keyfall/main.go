// Command keyfall is the reference command-line tool for Keyfall,
// forward-secure post-quantum sealed envelopes.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/verstehenmonk/prompt_library/keyfall"
)

const version = "0.1.0"

const usageText = `keyfall - forward-secure post-quantum sealed envelopes

Usage: keyfall <command> [flags]

Recipient commands (need the private state file):
  keygen       create an identity: a private state file and a public key bundle
  open         decrypt an envelope
  advance      shred the keys of epochs older than a retention window
  shred        shred the keys of an explicit range of epochs
  status       show which epochs can still be decrypted

Sender commands (need only public files):
  card         extract the public card for one epoch from a key bundle
  seal         encrypt a file to a recipient's current epoch

Other:
  inspect      describe any Keyfall file
  fingerprint  print the identity fingerprint of any Keyfall file
  version      print the version

Run "keyfall <command> -h" for the flags of a command.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// usageError marks errors that should print as usage problems (exit code 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

type env struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	e := &env{stdin: stdin, stdout: stdout, stderr: stderr}
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	cmds := map[string]func(*env, []string) error{
		"keygen":      cmdKeygen,
		"card":        cmdCard,
		"seal":        cmdSeal,
		"open":        cmdOpen,
		"advance":     cmdAdvance,
		"shred":       cmdShred,
		"status":      cmdStatus,
		"inspect":     cmdInspect,
		"fingerprint": cmdFingerprint,
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "keyfall %s\n", version)
		return 0
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "keyfall: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
	err := cmd(e, args[1:])
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "keyfall %s: %s\n", args[0], message(err))
		return 2
	default:
		fmt.Fprintf(stderr, "keyfall %s: %s\n", args[0], message(err))
		return 1
	}
}

// message is the text of an error as the CLI prints it. The library prefixes
// its errors with "keyfall: ", which the CLI's own prefix already says.
func message(err error) string {
	return strings.TrimPrefix(err.Error(), "keyfall: ")
}

func newFlagSet(e *env, name, summary string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "keyfall %s - %s\n\nFlags:\n", name, summary)
		fs.PrintDefaults()
	}
	return fs
}

// parse parses flags and rejects positional arguments unless allowed.
func parse(fs *flag.FlagSet, args []string, positional int) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err.Error()}
	}
	if fs.NArg() != positional {
		return usagef("expected %d positional argument(s), got %d", positional, fs.NArg())
	}
	return nil
}

// nowFlag is a -now flag: an RFC 3339 time or Unix seconds. It exists so that
// behaviour at other times can be tested and simulated.
type nowFlag struct{ t time.Time }

func (n *nowFlag) String() string { return "" }
func (n *nowFlag) Set(s string) error {
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		n.t = time.Unix(sec, 0)
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return fmt.Errorf("want RFC 3339 (2027-01-15T08:00:00Z) or Unix seconds")
	}
	n.t = t
	return nil
}
func (n *nowFlag) now() time.Time {
	if n.t.IsZero() {
		return time.Now()
	}
	return n.t
}
func addNow(fs *flag.FlagSet) *nowFlag {
	n := &nowFlag{}
	fs.Var(n, "now", "use this `time` instead of the system clock (RFC 3339 or Unix seconds; for testing)")
	return n
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

// ---- keygen ----

func cmdKeygen(e *env, args []string) error {
	fs := newFlagSet(e, "keygen", "create an identity")
	statePath := fs.String("state", "", "private state `file` to create (required; keep secret)")
	bundlePath := fs.String("bundle", "", "public key bundle `file` to create (required)")
	identityPath := fs.String("identity", "", "also write the bare public identity to this `file`")
	suiteName := fs.String("suite", "hybrid", "algorithm suite: hybrid (ML-KEM-768+X25519, ML-DSA-65+Ed25519) or cnsa2 (ML-KEM-1024, ML-DSA-87)")
	depth := fs.Int("depth", 12, "key tree depth; the identity has 2^depth epochs")
	epoch := fs.Duration("epoch", 24*time.Hour, "epoch `duration`: the granularity of forward secrecy and shredding")
	start := fs.String("start", "", "start of epoch 0 (RFC 3339 or Unix seconds; default: now, rounded down to a multiple of the epoch)")
	now := addNow(fs)
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *statePath == "" || *bundlePath == "" {
		return usagef("-state and -bundle are required")
	}
	suite, err := keyfall.ParseSuite(*suiteName)
	if err != nil {
		return usagef("unknown suite %q (want hybrid or cnsa2)", *suiteName)
	}
	if *epoch < time.Second || *epoch%time.Second != 0 {
		return usagef("-epoch must be a whole number of seconds, at least 1s")
	}
	var startTime time.Time
	if *start == "" {
		secs := int64(*epoch / time.Second)
		startTime = time.Unix(now.now().Unix()/secs*secs, 0)
	} else {
		var nf nowFlag
		if err := nf.Set(*start); err != nil {
			return usagef("-start: %v", err)
		}
		startTime = nf.t
	}
	for _, p := range []string{*statePath, *bundlePath, *identityPath} {
		if p == "" {
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite", p)
		}
	}

	st, bundle, err := keyfall.Generate(keyfall.Params{Suite: suite, Depth: *depth, EpochDuration: *epoch, Start: startTime})
	if err != nil {
		return usageError{err.Error()}
	}
	// The public files are written and synced first, the state last: after a
	// crash there must be no state whose bundle did not reach the disk, since
	// the bundle is the only copy of the public keys. If anything fails,
	// whatever was created is removed.
	var created []string
	fail := func(err error) error {
		for _, p := range created {
			os.Remove(p)
		}
		return err
	}
	if err := writeNewFile(*bundlePath, bundle.Bytes(), 0o644); err != nil {
		return fail(err)
	}
	created = append(created, *bundlePath)
	if *identityPath != "" {
		if err := writeNewFile(*identityPath, st.Identity().Bytes(), 0o644); err != nil {
			return fail(err)
		}
		created = append(created, *identityPath)
	}
	if err := keyfall.CreateStateFile(*statePath, st); err != nil {
		return fail(err)
	}
	printIdentity(e.stdout, st.Identity())
	fmt.Fprintf(e.stdout, "state:        %s (private; the only copy of your keys)\n", *statePath)
	fmt.Fprintf(e.stdout, "bundle:       %s (public; publish it)\n", *bundlePath)
	return nil
}

func printIdentity(w io.Writer, id *keyfall.Identity) {
	fmt.Fprintf(w, "fingerprint:  %s\n", id.FingerprintString())
	fmt.Fprintf(w, "suite:        %s\n", id.Suite())
	fmt.Fprintf(w, "epochs:       %d x %s\n", id.Epochs(), id.EpochDuration())
	fmt.Fprintf(w, "valid:        %s to %s\n", id.Start().Format(time.RFC3339), id.End().Format(time.RFC3339))
}

// ---- card ----

func cmdCard(e *env, args []string) error {
	fs := newFlagSet(e, "card", "extract the public card for one epoch from a key bundle")
	bundlePath := fs.String("bundle", "", "key bundle `file` (required)")
	outPath := fs.String("out", "", "card `file` to write (required)")
	epoch := fs.Int64("epoch", -1, "epoch `number` (default: the current epoch)")
	now := addNow(fs)
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *bundlePath == "" || *outPath == "" {
		return usagef("-bundle and -out are required")
	}
	bundle, err := readBundle(*bundlePath)
	if err != nil {
		return err
	}
	ep, err := pickEpoch(bundle.Identity(), *epoch, now.now())
	if err != nil {
		return err
	}
	card, err := bundle.Card(ep)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(*outPath, 0o644, func(w io.Writer) error {
		_, err := w.Write(card.Bytes())
		return err
	}); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "fingerprint:  %s\n", bundle.Identity().FingerprintString())
	fmt.Fprintf(e.stdout, "epoch:        %d (from %s)\n", ep, bundle.Identity().EpochStart(ep).Format(time.RFC3339))
	return nil
}

// pickEpoch returns the explicitly requested epoch, or the current one.
func pickEpoch(id *keyfall.Identity, requested int64, now time.Time) (uint32, error) {
	if requested >= 0 {
		if uint64(requested) >= id.Epochs() {
			return 0, fmt.Errorf("epoch %d is outside the identity's schedule (0..%d)", requested, id.Epochs()-1)
		}
		return uint32(requested), nil
	}
	ep, err := id.EpochAt(now)
	if err != nil {
		return 0, fmt.Errorf("%w (identity valid %s to %s)", err, id.Start().Format(time.RFC3339), id.End().Format(time.RFC3339))
	}
	return ep, nil
}

// ---- seal ----

func cmdSeal(e *env, args []string) error {
	fs := newFlagSet(e, "seal", "encrypt a file to a recipient's current epoch")
	toPath := fs.String("to", "", "recipient's epoch card or key bundle `file` (required)")
	pin := fs.String("pin", "", "require the recipient to have this `fingerprint` (hex)")
	signPath := fs.String("sign", "", "sign the envelope with the identity in this private state `file`")
	inPath := fs.String("in", "-", "plaintext `file` (- for standard input)")
	outPath := fs.String("out", "", "envelope `file` to write (required; - for standard output)")
	epoch := fs.Int64("epoch", -1, "seal to this epoch `number` instead of the current one")
	now := addNow(fs)
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *toPath == "" || *outPath == "" {
		return usagef("-to and -out are required")
	}

	data, err := os.ReadFile(*toPath)
	if err != nil {
		return err
	}
	var card *keyfall.Card
	switch magic(data) {
	case "KFEC":
		if card, err = keyfall.ParseCard(data); err != nil {
			return fmt.Errorf("%s: %w", *toPath, err)
		}
		want, err := pickEpoch(card.Identity(), *epoch, now.now())
		if err != nil {
			return err
		}
		if card.Epoch() != want {
			return fmt.Errorf("%s is the card for epoch %d, but the epoch to seal to is %d; get the current card", *toPath, card.Epoch(), want)
		}
	case "KFBN":
		bundle, err := keyfall.ParseBundle(data)
		if err != nil {
			return fmt.Errorf("%s: %w", *toPath, err)
		}
		ep, err := pickEpoch(bundle.Identity(), *epoch, now.now())
		if err != nil {
			return err
		}
		if card, err = bundle.Card(ep); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s is neither an epoch card nor a key bundle", *toPath)
	}

	fp := card.Identity().FingerprintString()
	if *pin != "" {
		if !strings.EqualFold(strings.TrimSpace(*pin), fp) {
			return fmt.Errorf("recipient fingerprint is %s, which does not match -pin", fp)
		}
	} else {
		fmt.Fprintf(e.stderr, "keyfall: recipient %s is not pinned; verify this fingerprint out of band\n", fp)
	}

	var opts *keyfall.SealOptions
	if *signPath != "" {
		signer, err := keyfall.LoadStateFile(*signPath)
		if err != nil {
			return fmt.Errorf("%s: %w", *signPath, err)
		}
		opts = &keyfall.SealOptions{Signer: signer}
	}

	in, closeIn, err := openInput(e, *inPath)
	if err != nil {
		return err
	}
	defer closeIn()

	if *outPath == "-" {
		return keyfall.Seal(e.stdout, in, card, opts)
	}
	return writeFileAtomic(*outPath, 0o644, func(w io.Writer) error {
		return keyfall.Seal(w, in, card, opts)
	})
}

// ---- open ----

func cmdOpen(e *env, args []string) error {
	fs := newFlagSet(e, "open", "decrypt an envelope")
	statePath := fs.String("state", "", "private state `file` (required)")
	inPath := fs.String("in", "-", "envelope `file` (- for standard input)")
	outPath := fs.String("out", "", "plaintext `file` to write (required). It appears only if the whole envelope verifies")
	var from multiFlag
	fs.Var(&from, "from", "accept only envelopes signed by the identity in this `file` (identity, card or bundle; repeatable)")
	requireSigned := fs.Bool("require-signed", false, "reject unsigned envelopes")
	maxFuture := fs.Int64("max-future", -1, "reject envelopes sealed more than this `number` of epochs in the future (-1: no limit)")
	now := addNow(fs)
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *statePath == "" || *outPath == "" {
		return usagef("-state and -out are required")
	}
	if *outPath == "-" {
		return usagef("-out must be a file: plaintext is released only after the whole envelope has been verified")
	}
	st, err := keyfall.LoadStateFile(*statePath)
	if err != nil {
		return fmt.Errorf("%s: %w", *statePath, err)
	}
	opts := &keyfall.OpenOptions{RequireSigned: *requireSigned}
	for _, p := range from {
		id, err := readIdentity(p)
		if err != nil {
			return err
		}
		opts.TrustedSenders = append(opts.TrustedSenders, id)
	}
	if *maxFuture >= 0 {
		id := st.Identity()
		t := now.now()
		opts.EpochPolicy = func(epoch uint32) error {
			var cur int64 = -1 // before the first epoch
			if c, err := id.EpochAt(t); err == nil {
				cur = int64(c)
			} else if errors.Is(err, keyfall.ErrExpired) {
				cur = int64(id.Epochs())
			}
			if int64(epoch)-cur > *maxFuture {
				return fmt.Errorf("envelope is sealed to epoch %d, more than %d epoch(s) after the current epoch %d", epoch, *maxFuture, cur)
			}
			return nil
		}
	}

	in, closeIn, err := openInput(e, *inPath)
	if err != nil {
		return err
	}
	defer closeIn()

	var res *keyfall.OpenResult
	if err := writeFileAtomic(*outPath, 0o600, func(w io.Writer) error {
		var err error
		res, err = st.Open(w, in, opts)
		return err
	}); err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "keyfall: opened %d bytes sealed to epoch %d\n", res.Size, res.Epoch)
	fmt.Fprintf(e.stderr, "keyfall: envelope id %s\n", hex.EncodeToString(res.ID))
	switch {
	case res.Sender == nil:
		fmt.Fprintln(e.stderr, "keyfall: envelope is NOT signed; the sender is unknown")
	case len(opts.TrustedSenders) > 0:
		fmt.Fprintf(e.stderr, "keyfall: signed by trusted sender %s\n", res.Sender.FingerprintString())
	default:
		fmt.Fprintf(e.stderr, "keyfall: signed by %s (not checked against a trusted sender; use -from)\n", res.Sender.FingerprintString())
	}
	return nil
}

// ---- advance, shred, status ----

func cmdAdvance(e *env, args []string) error {
	fs := newFlagSet(e, "advance", "shred the keys of epochs older than a retention window")
	statePath := fs.String("state", "", "private state `file` (required)")
	retain := fs.Int64("retain", -1, "keep the current epoch and this `number` of epochs before it; shred everything older (required)")
	dryRun := fs.Bool("dry-run", false, "show what would be shredded without changing anything")
	now := addNow(fs)
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *statePath == "" || *retain < 0 {
		return usagef("-state and -retain (>= 0) are required")
	}
	return updateState(e, *statePath, *dryRun, func(st *keyfall.State) (uint32, uint64, error) {
		// The window keeps moving after the identity has expired, so that
		// its final epochs are shredded too.
		return 0, st.Identity().RetentionStart(now.now(), uint64(*retain)), nil
	})
}

func cmdShred(e *env, args []string) error {
	fs := newFlagSet(e, "shred", "shred the keys of an explicit range of epochs")
	statePath := fs.String("state", "", "private state `file` (required)")
	first := fs.Int64("first", -1, "first epoch `number` to shred (required)")
	end := fs.Int64("end", -1, "shred up to but not including this epoch `number` (required)")
	dryRun := fs.Bool("dry-run", false, "show what would be shredded without changing anything")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *statePath == "" || *first < 0 || *end < 0 {
		return usagef("-state, -first and -end are required")
	}
	if *end < *first || *first > int64(^uint32(0)) {
		return usagef("need 0 <= first <= end")
	}
	return updateState(e, *statePath, *dryRun, func(*keyfall.State) (uint32, uint64, error) {
		return uint32(*first), uint64(*end), nil
	})
}

// updateState shreds the range chosen by pick, or with dryRun only reports it.
func updateState(e *env, path string, dryRun bool, pick func(*keyfall.State) (first uint32, end uint64, err error)) error {
	report := func(st *keyfall.State, first uint32, end uint64, n uint64, verb string) {
		if end > st.Identity().Epochs() {
			end = st.Identity().Epochs()
		}
		if n == 0 {
			fmt.Fprintf(e.stdout, "nothing to shred: no live epochs in [%d, %d)\n", first, end)
			return
		}
		id := st.Identity()
		fmt.Fprintf(e.stdout, "%s %d epoch(s) in [%d, %d), covering %s to %s\n", verb, n, first, end,
			id.EpochStart(first).Format(time.RFC3339),
			id.EpochStart(uint32(end)).Format(time.RFC3339))
	}
	if dryRun {
		st, err := keyfall.LoadStateFile(path)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		first, end, err := pick(st)
		if err != nil {
			return err
		}
		n, err := st.Shred(first, end) // in memory only; never written
		if err != nil {
			return err
		}
		report(st, first, end, n, "would shred")
		return nil
	}
	var (
		done  *keyfall.State
		first uint32
		end   uint64
		n     uint64
	)
	// An update is short and must not be cut off half way, which would leave
	// its lock file behind: a signal is acted on once the update is complete.
	restore := deferSignals()
	err := keyfall.UpdateStateFile(path, func(st *keyfall.State) (err error) {
		if first, end, err = pick(st); err != nil {
			return err
		}
		n, err = st.Shred(first, end)
		done = st
		return err
	})
	interrupted := restore()
	if err != nil {
		return err
	}
	// Reported only now that the new state is on disk.
	report(done, first, end, n, "shredded")
	if interrupted {
		return errors.New("interrupted (the update was completed first)")
	}
	return nil
}

// deferSignals postpones SIGINT and SIGTERM until the returned function is
// called. That function reports whether one arrived in the meantime.
func deferSignals() (restore func() (interrupted bool)) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return func() bool {
		signal.Stop(ch)
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
}

func cmdStatus(e *env, args []string) error {
	fs := newFlagSet(e, "status", "show which epochs can still be decrypted")
	statePath := fs.String("state", "", "private state `file` (required)")
	now := addNow(fs)
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *statePath == "" {
		return usagef("-state is required")
	}
	st, err := keyfall.LoadStateFile(*statePath)
	if err != nil {
		return fmt.Errorf("%s: %w", *statePath, err)
	}
	id := st.Identity()
	printIdentity(e.stdout, id)
	switch cur, err := id.EpochAt(now.now()); {
	case err == nil:
		fmt.Fprintf(e.stdout, "current:      epoch %d\n", cur)
	default:
		fmt.Fprintf(e.stdout, "current:      none (%v)\n", err)
	}
	printLive(e.stdout, st)
	return nil
}

func printLive(w io.Writer, st *keyfall.State) {
	id := st.Identity()
	var live uint64
	ranges := st.LiveRanges()
	for _, r := range ranges {
		live += r.Count()
	}
	fmt.Fprintf(w, "live epochs:  %d of %d (%d shredded)\n", live, id.Epochs(), id.Epochs()-live)
	for _, r := range ranges {
		fmt.Fprintf(w, "  [%d, %d)  %s to %s\n", r.First, r.End,
			id.EpochStart(r.First).Format(time.RFC3339),
			id.EpochStart(uint32(r.End)).Format(time.RFC3339))
	}
}

// ---- inspect, fingerprint ----

func cmdInspect(e *env, args []string) error {
	fs := newFlagSet(e, "inspect", "describe any Keyfall file")
	if err := parse(fs, args, 1); err != nil {
		return err
	}
	path := fs.Arg(0)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return fmt.Errorf("%s is not a Keyfall file", path)
	}
	if string(head) == "KFEV" {
		// Envelopes can be large: read only the header.
		info, err := keyfall.ReadEnvelopeInfo(io.MultiReader(bytes.NewReader(head), f))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintln(e.stdout, "type:         envelope")
		fmt.Fprintf(e.stdout, "suite:        %s\n", info.Suite)
		fmt.Fprintf(e.stdout, "recipient:    %s\n", hex.EncodeToString(info.Recipient))
		fmt.Fprintf(e.stdout, "epoch:        %d\n", info.Epoch)
		fmt.Fprintf(e.stdout, "signed:       %v\n", info.Signed)
		fmt.Fprintf(e.stdout, "id:           %s\n", hex.EncodeToString(info.ID))
		fmt.Fprintln(e.stdout, "note:         header fields are not authenticated until the envelope is opened")
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	switch magic(data) {
	case "KFID":
		id, err := keyfall.ParseIdentity(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintln(e.stdout, "type:         identity")
		printIdentity(e.stdout, id)
	case "KFEC":
		card, err := keyfall.ParseCard(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintln(e.stdout, "type:         epoch card")
		printIdentity(e.stdout, card.Identity())
		fmt.Fprintf(e.stdout, "epoch:        %d (%s to %s)\n", card.Epoch(),
			card.Identity().EpochStart(card.Epoch()).Format(time.RFC3339),
			card.Identity().EpochStart(card.Epoch()).Add(card.Identity().EpochDuration()).Format(time.RFC3339))
	case "KFBN":
		bundle, err := keyfall.ParseBundle(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintln(e.stdout, "type:         key bundle")
		printIdentity(e.stdout, bundle.Identity())
	case "KFST":
		st, err := keyfall.ParseState(data)
		clear(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintln(e.stdout, "type:         private state (KEEP SECRET)")
		printIdentity(e.stdout, st.Identity())
		printLive(e.stdout, st)
	default:
		return fmt.Errorf("%s is not a Keyfall file", path)
	}
	return nil
}

func cmdFingerprint(e *env, args []string) error {
	fs := newFlagSet(e, "fingerprint", "print the identity fingerprint of any Keyfall file")
	if err := parse(fs, args, 1); err != nil {
		return err
	}
	id, err := readIdentity(fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, id.FingerprintString())
	return nil
}

// ---- helpers ----

func magic(data []byte) string {
	if len(data) < 4 {
		return ""
	}
	return string(data[:4])
}

func readBundle(path string) (*keyfall.Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := keyfall.ParseBundle(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

// readIdentity extracts the verified identity from an identity, card, bundle
// or state file.
func readIdentity(path string) (*keyfall.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id *keyfall.Identity
	switch magic(data) {
	case "KFID":
		id, err = keyfall.ParseIdentity(data)
	case "KFEC":
		var c *keyfall.Card
		if c, err = keyfall.ParseCard(data); err == nil {
			id = c.Identity()
		}
	case "KFBN":
		var b *keyfall.Bundle
		if b, err = keyfall.ParseBundle(data); err == nil {
			id = b.Identity()
		}
	case "KFST":
		var st *keyfall.State
		st, err = keyfall.ParseState(data)
		clear(data)
		if err == nil {
			id = st.Identity()
		}
	default:
		return nil, fmt.Errorf("%s does not contain a Keyfall identity", path)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return id, nil
}

func openInput(e *env, path string) (io.Reader, func(), error) {
	if path == "-" {
		return e.stdin, func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

// fsync makes a file or a directory durable. It is a variable so that tests
// can observe what is synced, and when.
var fsync = func(f *os.File) error { return f.Sync() }

// writeNewFile creates a file that must not exist yet and makes it durable:
// its contents and its directory entry are synced before it returns.
func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = fsync(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// syncDir makes the entries of a directory durable. Some file systems cannot
// sync a directory and say so; that is not an error.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := fsync(d); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		d.Close()
		return err
	}
	return d.Close()
}

// writeFileAtomic writes a file through a temporary file in the same
// directory and renames it into place only if fill succeeds. On failure
// nothing is left behind and an existing file at path is untouched.
//
// The temporary file is also removed if the process is interrupted or
// terminated: for "open" it holds plaintext that is not authenticated yet.
func writeFileAtomic(path string, mode os.FileMode, fill func(io.Writer) error) (err error) {
	tmp, err := createTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-", mode)
	if err != nil {
		return err
	}
	stop := removeOnInterrupt(tmp.Name())
	defer stop()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err = fill(tmp); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// createTemp creates a new file with a random name in dir. Unlike
// os.CreateTemp followed by Chmod, the mode is subject to the umask.
func createTemp(dir, prefix string, mode os.FileMode) (*os.File, error) {
	for range 100 {
		var r [8]byte
		rand.Read(r[:])
		f, err := os.OpenFile(filepath.Join(dir, prefix+hex.EncodeToString(r[:])), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return f, err
	}
	return nil, errors.New("cannot create a temporary file")
}

// removeOnInterrupt removes the file at path and ends the process if it is
// interrupted or terminated before stop is called.
func removeOnInterrupt(path string) (stop func()) {
	ch := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-ch:
			os.Remove(path)
			code := 130 // 128 + SIGINT
			if sig == syscall.SIGTERM {
				code = 143
			}
			os.Exit(code)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}
