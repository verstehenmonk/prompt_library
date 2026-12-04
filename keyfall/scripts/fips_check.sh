#!/usr/bin/env bash
# Runs the CNSA 2.0 suite in Go's FIPS 140-only mode, in which the Go runtime
# refuses every algorithm and parameter set that is not FIPS-approved.
#
#   scripts/fips_check.sh
#
#   1. the library tests, restricted to the CNSA 2.0 suite,
#   2. a CLI life cycle: keygen, signed seal, open, shred, refusal to open,
#   3. the hybrid suite, which must be refused (X25519 is not approved).
#
# This shows which algorithms are used. It is not a FIPS 140-3 validation and
# does not use a validated module; see docs/SECURITY.md, section 8.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

(cd "$here" && go build -o "$work/keyfall" ./cmd/keyfall)
export GODEBUG=fips140=only

# The package example uses the hybrid suite, so only tests and fuzz seeds run.
(cd "$here" && KEYFALL_TEST_SUITES=cnsa2 go test -count=1 -run '^(Test|Fuzz)' .)

kf="$work/keyfall"
cd "$work"
"$kf" keygen -suite cnsa2 -depth 6 -state r.state -bundle r.bundle >/dev/null
"$kf" keygen -suite cnsa2 -depth 4 -state s.state -bundle s.bundle -identity s.id >/dev/null
fp="$("$kf" fingerprint r.bundle)"
head -c 200000 /dev/urandom >msg.bin
"$kf" seal -to r.bundle -pin "$fp" -sign s.state -in msg.bin -out msg.kf
"$kf" open -state r.state -in msg.kf -out out.bin -from s.id 2>/dev/null
cmp msg.bin out.bin
epoch="$("$kf" inspect msg.kf | awk '$1 == "epoch:" {print $2}')"
"$kf" shred -state r.state -first "$epoch" -end "$((epoch + 1))" >/dev/null
if "$kf" open -state r.state -in msg.kf -out again.bin 2>err.txt; then
	echo "FAIL: the envelope opened after its epoch was shredded" >&2
	exit 1
fi
grep -q "shredded" err.txt
test ! -e again.bin
echo "ok  	CLI life cycle with the CNSA 2.0 suite"

if "$kf" keygen -suite hybrid -depth 4 -state h.state -bundle h.bundle 2>err.txt; then
	echo "FAIL: the hybrid suite was accepted in FIPS 140-only mode" >&2
	exit 1
fi
grep -q "FIPS 140-only" err.txt
test ! -e h.state -a ! -e h.bundle
echo "ok  	hybrid suite refused: $(sed 's/^keyfall keygen: //' err.txt)"
