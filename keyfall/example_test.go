package keyfall_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/verstehenmonk/prompt_library/keyfall"
)

// Example walks through the life of an envelope: a recipient creates an
// identity, a sender seals to the current epoch knowing only a fingerprint,
// the recipient opens the envelope, and the retention job later makes it
// permanently unreadable.
func Example() {
	dir, err := os.MkdirTemp("", "keyfall-example")
	check(err)
	defer os.RemoveAll(dir)
	statePath := filepath.Join(dir, "recipient.state")

	// Recipient, once: 64 daily epochs starting on 1 January 2027.
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	state, bundle, err := keyfall.Generate(keyfall.Params{
		Suite:         keyfall.SuiteHybrid,
		Depth:         6,
		EpochDuration: 24 * time.Hour,
		Start:         start,
	})
	check(err)
	check(keyfall.CreateStateFile(statePath, state))
	published := bundle.Bytes()                    // goes to any directory
	pinned := state.Identity().FingerprintString() // goes to senders out of band

	// Sender, on day 3: needs only the published bundle and the fingerprint.
	day3 := start.Add(3*24*time.Hour + time.Hour)
	b, err := keyfall.ParseBundle(published) // verifies the signature and every key
	check(err)
	if b.Identity().FingerprintString() != pinned {
		panic("not the recipient we know")
	}
	epoch, err := b.Identity().EpochAt(day3)
	check(err)
	card, err := b.Card(epoch)
	check(err)
	var envelope bytes.Buffer
	check(keyfall.Seal(&envelope, strings.NewReader("wire 1,250,000.00 to account 0000-1111"), card, nil))

	// Recipient, on day 3.
	st, err := keyfall.LoadStateFile(statePath)
	check(err)
	var plaintext bytes.Buffer
	res, err := st.Open(&plaintext, bytes.NewReader(envelope.Bytes()), nil)
	check(err) // on error, discard whatever was written to plaintext
	fmt.Printf("day 3:  opened %d bytes sealed to epoch %d\n", res.Size, res.Epoch)

	// Retention job, on day 40: keep the current epoch and the 30 before it.
	// The job runs on a schedule, and keeps running after the identity has
	// expired until nothing is left.
	day40 := start.Add(40 * 24 * time.Hour)
	var shredded uint64
	check(keyfall.UpdateStateFile(statePath, func(st *keyfall.State) (err error) {
		shredded, err = st.Advance(day40, 30)
		return err
	}))
	fmt.Printf("day 40: shredded %d epochs\n", shredded) // on disk now

	// Anyone holding the complete state after day 40.
	st, err = keyfall.LoadStateFile(statePath)
	check(err)
	_, err = st.Open(io.Discard, bytes.NewReader(envelope.Bytes()), nil)
	fmt.Println("day 40: envelope is gone for good:", errors.Is(err, keyfall.ErrEpochShredded))

	// Output:
	// day 3:  opened 38 bytes sealed to epoch 3
	// day 40: shredded 10 epochs
	// day 40: envelope is gone for good: true
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
