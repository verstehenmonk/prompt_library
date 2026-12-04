#!/usr/bin/env bash
# End-to-end demonstration of Keyfall.
#
#   scripts/demo.sh            build the CLI and run the demo in a temp dir
#
# The demo uses a fixed clock (-now) so that it is reproducible. It shows:
#   1. a recipient creating an identity,
#   2. a sender sealing a signed file to the recipient's current epoch, having
#      checked nothing but a fingerprint,
#   3. the recipient opening it,
#   4. the recipient's retention job shredding old epochs,
#   5. the same envelope being permanently unopenable afterwards, even with
#      the recipient's complete private state.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

(cd "$here" && go build -o "$work/keyfall" ./cmd/keyfall)
kf="$work/keyfall"
cd "$work"

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

day0="2027-01-01T00:00:00Z"
day3="2027-01-04T12:00:00Z"
day40="2027-02-10T12:00:00Z"

say "Recipient: create an identity (64 daily epochs, hybrid suite)"
"$kf" keygen -state recipient.state -bundle recipient.bundle -depth 6 -epoch 24h -start "$day0" -now "$day0"
fp="$("$kf" fingerprint recipient.bundle)"
echo "fingerprint to publish out of band: $fp"

say "Sender: create a signing identity"
"$kf" keygen -state sender.state -bundle sender.bundle -identity sender.id -depth 1 -epoch 24h -start "$day0" -now "$day0" >/dev/null
echo "sender fingerprint: $("$kf" fingerprint sender.id)"

say "Sender, day 3: seal a file to the recipient's current epoch"
printf 'Q4 wire instructions: account 0000-1111, amount 1,250,000.00\n' > message.txt
# The bundle may come from any untrusted directory: it is checked against the pin.
"$kf" seal -to recipient.bundle -pin "$fp" -sign sender.state -in message.txt -out message.kf -now "$day3"
"$kf" inspect message.kf

say "Recipient, day 3: open it, accepting only this sender"
"$kf" open -state recipient.state -from sender.id -in message.kf -out opened.txt -now "$day3"
cmp message.txt opened.txt && echo "plaintext matches"

say "An attacker records message.kf today. Nothing else leaks yet."
cp message.kf harvested.kf

say "Recipient, day 40: the retention job keeps 30 days and shreds the rest"
"$kf" advance -state recipient.state -retain 30 -now "$day40"
"$kf" status -state recipient.state -now "$day40"

say "Day 40: the attacker steals the recipient's complete private state"
cp recipient.state stolen.state
if "$kf" open -state stolen.state -in harvested.kf -out stolen.txt -now "$day40"; then
    echo "UNEXPECTED: the harvested envelope opened" >&2
    exit 1
fi
[ ! -e stolen.txt ] && echo "the harvested envelope cannot be opened: its epoch key no longer exists anywhere"

say "Envelopes inside the retention window still open"
printf 'recent\n' > recent.txt
"$kf" seal -to recipient.bundle -pin "$fp" -in recent.txt -out recent.kf -now "$day40"
"$kf" open -state recipient.state -in recent.kf -out recent.out -now "$day40"
cmp recent.txt recent.out && echo "plaintext matches"

say "Demo complete"
