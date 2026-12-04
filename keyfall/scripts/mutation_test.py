#!/usr/bin/env python3
"""Mutation test: checks that the test suite notices broken security checks.

Each mutant below disables or weakens exactly one check or derivation in a
copy of the source tree. The test suite must fail for every mutant. A mutant
that still passes ("survives") marks a check that no test exercises.

Usage:  python3 scripts/mutation_test.py [-j N] [name-substring ...]
"""

import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (name, file, [(old, new), ...]); every `old` must occur exactly once.
MUTANTS = [
    # ---- envelope.go: opening
    ("open: data after the final frame is ignored", "envelope.go",
     [("\tcase n != 0:\n", "\tcase n != 0 && false:\n")]),
    ("open: envelope signature is not verified", "envelope.go",
     [("if err := si.verifySig(sender.sigPK, purposeEnvelope, msg, sig); err != nil {",
       "if err := func() error { _ = msg; return nil }(); err != nil {")]),
    ("open: sender is not checked against the trusted set", "envelope.go",
     [("if !trusted {", "if !trusted && false {")]),
    ("open: unsigned envelopes pass RequireSigned", "envelope.go",
     [("if requireSigned && !info.Signed {", "if requireSigned && !info.Signed && false {")]),
    ("open: recipient fingerprint is not checked", "envelope.go",
     [("if si != id.suite || !bytes.Equal(info.Recipient, id.fp) {", "if si != id.suite {")]),
    ("open: epoch policy is not consulted", "envelope.go",
     [("if opts.EpochPolicy != nil {", "if false {")]),
    ("open: unknown header flags are accepted", "envelope.go",
     [("if flags&^flagSigned != 0 {", "if false {")]),
    ("open: unknown envelope version is accepted", "envelope.go",
     [("if fixed[4] != formatVersion {", "if false {")]),
    ("open: empty final frame after data is accepted", "envelope.go",
     [("if len(pt) == 0 && seenData {", "if len(pt) == 0 && seenData && false {")]),
    ("open: short data frames are accepted", "envelope.go",
     [("ok = !seenLast && n == ChunkSize+tagLen", "ok = !seenLast && n >= tagLen && n <= ChunkSize+tagLen")]),
    ("open: final frame has no upper length bound", "envelope.go",
     [("ok = !seenLast && n >= tagLen && n <= ChunkSize+tagLen", "ok = !seenLast && n >= tagLen")]),
    ("open: a second final frame is accepted", "envelope.go",
     [("ok = !seenLast && n >= tagLen && n <= ChunkSize+tagLen", "ok = n >= tagLen && n <= ChunkSize+tagLen")]),
    ("open: data frames are accepted after the final frame", "envelope.go",
     [("ok = !seenLast && n == ChunkSize+tagLen", "ok = n == ChunkSize+tagLen")]),
    ("open: signature frame is accepted before the final frame", "envelope.go",
     [("ok = seenLast && info.Signed && n == sigLen", "ok = info.Signed && n == sigLen")]),
    ("open: sender identity of another suite is accepted", "envelope.go",
     [("if sender.suite != si || len(sig) != si.sigLen {", "if false {")]),
    ("open: payload frame limit is not enforced", "envelope.go",
     [("\t\t\tif frames == maxPayloadFrames {\n\t\t\t\treturn nil, fmt.Errorf(\"%w: too many frames\", ErrMalformed)",
       "\t\t\tif false {\n\t\t\t\treturn nil, fmt.Errorf(\"%w: too many frames\", ErrMalformed)")]),
    ("open: signature frame counts towards the frame limit", "envelope.go",
     [("\t\tif typ != frameSig {\n\t\t\tif frames == maxPayloadFrames {", "\t\tif true {\n\t\t\tif frames == maxPayloadFrames {")]),
    ("seal: payload frame limit is not enforced", "envelope.go",
     [("\t\tif frames == maxPayloadFrames {\n\t\t\treturn ErrTooLarge", "\t\tif false {\n\t\t\treturn ErrTooLarge")]),
    ("seal: frame limit is off by one", "envelope.go",
     [("\t\tif frames == maxPayloadFrames {\n\t\t\treturn ErrTooLarge", "\t\tif frames+1 == maxPayloadFrames {\n\t\t\treturn ErrTooLarge")]),
    ("envelope: the frame limit is not 2^32", "envelope.go",
     [("var maxPayloadFrames uint64 = 1 << 32", "var maxPayloadFrames uint64 = 1 << 31")]),
    ("envelope: ID does not cover the KEM ciphertext", "envelope.go",
     [("ID:        si.hash(labelHeader, header),", "ID:        si.hash(labelHeader, header[:si.headerPrefixLen()]),")]),
    # ---- envelope.go: bindings shared by seal and open
    ("envelope: frame type is not authenticated", "envelope.go",
     [("hs.Seal([]byte{typ}, plaintext)", "hs.Seal(nil, plaintext)"),
      ("hr.Open([]byte{typ}, buf[:n])", "hr.Open(nil, buf[:n])")]),
    ("envelope: header is not bound into the key schedule", "envelope.go",
     [("\tb = append(b, headerPrefix...)\n", "\t_ = headerPrefix\n")]),
    ("envelope: epoch key is not bound into the key schedule", "envelope.go",
     [("\tb = append(b, epochKeyHash...)\n\treturn b\n", "\t_ = epochKeyHash\n\treturn b\n")]),
    ("envelope: signature does not cover the header", "envelope.go",
     [("\tb = append(b, s.hash(labelHeader, header)...)\n", "\tb = append(b, s.hash(labelHeader, header[:4])...)\n")]),
    ("envelope: signature does not cover the payload length", "envelope.go",
     [("\tb = binary.BigEndian.AppendUint64(b, size)\n", "\tb = binary.BigEndian.AppendUint64(b, 0*size)\n")]),
    ("envelope: signature does not cover the payload digest", "envelope.go",
     [("\tb = append(b, payloadDigest...)\n\treturn b\n", "\tb = append(b, make([]byte, len(payloadDigest))...)\n\treturn b\n")]),
    ("seal: last full chunk is followed by an empty final frame", "envelope.go",
     [("\t\tif n == ChunkSize {\n\t\t\tif m, err = readChunk(src, next); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t}\n",
       "\t\tif n == ChunkSize {\n\t\t\tif m, err = readChunk(src, next); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tif m == 0 {\n\t\t\t\tm = -1\n\t\t\t}\n\t\t}\n"),
      ("\t\tcur, next = next, cur\n\t\tn = m\n", "\t\tcur, next = next, cur\n\t\tn = max(m, 0)\n")]),
    # ---- identity.go
    ("identity: self-signature is not verified", "identity.go",
     [("if err := si.verifySig(id.sigPK, purposeIdentity, tbs, sig); err != nil {",
       "if err := func() error { _ = sig; return nil }(); err != nil {")]),
    ("identity: fingerprint covers the signature", "identity.go",
     [("id.fp = si.hash(labelFingerprint, tbs)", "id.fp = si.hash(labelFingerprint, raw)")]),
    ("identity: depth is not range-checked", "identity.go",
     [("if id.depth < MinDepth || id.depth > MaxDepth {", "if false {")]),
    ("identity: zero epoch length is accepted", "identity.go",
     [("if id.epochSeconds == 0 {", "if false {")]),
    ("identity: start time is not range-checked", "identity.go",
     [("if start > uint64(maxStart) {", "if false {")]),
    ("identity: trailing bytes are accepted", "identity.go",
     [("\tif len(rest) != 0 {\n\t\treturn nil, fmt.Errorf(\"%w: trailing bytes after identity\", ErrMalformed)",
       "\tif len(rest) != 0 && false {\n\t\treturn nil, fmt.Errorf(\"%w: trailing bytes after identity\", ErrMalformed)")]),
    ("identity: EpochAt accepts times before the start", "identity.go",
     [("\tif sec < id.start {\n\t\treturn 0, ErrNotYetValid\n\t}\n", "")]),
    ("identity: EpochAt accepts times after the end", "identity.go",
     [("\tif e >= id.Epochs() {\n\t\treturn 0, ErrExpired\n\t}\n", "")]),
    ("card: Merkle proof is not verified", "identity.go",
     [("if err := si.verifyMerkle(&id.treeID, id.depth, epoch, leaf, proof, id.root); err != nil {",
       "if err := func() error { _ = leaf; return nil }(); err != nil {")]),
    ("bundle: keys are not checked against the root", "identity.go",
     [("if !bytes.Equal(tree.root(), id.root) {", "if false {")]),
    # ---- merkle.go
    ("merkle: proof verification ignores the root", "merkle.go",
     [("if !bytes.Equal(cur, root) {", "if !bytes.Equal(cur, root) && false {")]),
    ("merkle: left and right are swapped in verification", "merkle.go",
     [("if idx&1 == 1 {", "if idx&1 == 0 {")]),
    ("merkle: leaf does not bind the epoch", "merkle.go",
     [("return s.hash(labelMerkleLeaf, treeID[:], idx[:], pk)", "return s.hash(labelMerkleLeaf, treeID[:], pk)")]),
    ("merkle: node does not bind its position", "merkle.go",
     [("return s.hash(labelMerkleNode, treeID[:], pos[:], left, right)", "return s.hash(labelMerkleNode, treeID[:], left, right)")]),
    ("merkle: proof length is not checked", "merkle.go",
     [("if len(proof) != int(depth)*s.hashLen {", "if len(proof) < int(depth)*s.hashLen {")]),
    # ---- identity.go and state.go: retention arithmetic
    ("identity: the retention window stops moving when the identity expires", "identity.go",
     [("\tcur := uint64(sec-id.start) / uint64(id.epochSeconds)\n\tif cur <= retain {",
       "\tcur := min(uint64(sec-id.start)/uint64(id.epochSeconds), id.Epochs()-1)\n\tif cur <= retain {")]),
    ("identity: the retention window is one epoch short", "identity.go",
     [("\treturn min(cur-retain, id.Epochs())\n", "\treturn min(cur-retain+1, id.Epochs())\n")]),
    ("identity: the retention window is one epoch long", "identity.go",
     [("\tif cur <= retain {\n\t\treturn 0\n\t}\n\treturn min(cur-retain, id.Epochs())\n",
       "\tif cur <= retain+1 {\n\t\treturn 0\n\t}\n\treturn min(cur-retain-1, id.Epochs())\n")]),
    ("identity: RetentionStart is not capped at the number of epochs", "identity.go",
     [("\treturn min(cur-retain, id.Epochs())\n", "\treturn cur - retain\n")]),
    ("identity: EpochStart overflows past the last epoch", "identity.go",
     [("\te := min(uint64(epoch), id.Epochs())\n", "\te := uint64(epoch)\n")]),
    ("state: Advance ignores the retention window", "state.go",
     [("return st.Shred(0, st.identity.RetentionStart(now, retain))", "return st.Shred(0, st.identity.RetentionStart(now, 0))")]),
    # ---- tree.go
    ("tree: removed seeds are not erased", "tree.go",
     [("\tfor _, s := range doomed {\n\t\tclear(s)\n\t}\n", "\t_ = doomed\n")]),
    ("tree: puncture misses a node starting at the range start", "tree.go",
     [("if lo <= a && b <= hi { // inside the range: drop", "if lo < a && b <= hi { // inside the range: drop")]),
    ("tree: puncture misses a node ending at the range end", "tree.go",
     [("if lo <= a && b <= hi { // inside the range: drop", "if lo <= a && b < hi { // inside the range: drop")]),
    ("tree: puncture keeps a node that touches the range", "tree.go",
     [("if b <= lo || a >= hi { // disjoint from the range: keep", "if b <= lo+1 || a >= hi { // disjoint from the range: keep")]),
    ("tree: both children share a seed", "tree.go",
     [("idx := n.index<<1 | bit", "idx := n.index << 1")]),
    ("tree: leaf derivation walks the wrong branch", "tree.go",
     [("bit := uint32(e>>(cur.height-1)) & 1", "bit := uint32(e>>cur.height) & 1")]),
    ("tree: shredded leaf is derived from a neighbour", "tree.go",
     [("if i == len(t.nodes) || t.nodes[i].first() > e {\n\t\treturn nil, ErrEpochShredded", "if i == len(t.nodes) {\n\t\treturn nil, ErrEpochShredded")]),
    ("tree: has() reports shredded epochs as live", "tree.go",
     [("return i < len(t.nodes) && t.nodes[i].first() <= e", "return i < len(t.nodes)")]),
    ("tree: overlapping nodes pass validation", "tree.go",
     [("if i > 0 && n.first() < prevEnd {", "if i > 0 && n.first() < prevEnd && false {")]),
    # ---- state.go
    ("state: checksum is not verified", "state.go",
     [("if !bytes.Equal(si.hash(labelChecksum, body), sum) {", "if !bytes.Equal(si.hash(labelChecksum, body), sum) && false {")]),
    ("state: signing key is not matched to the identity", "state.go",
     [("if !bytes.Equal(sk.publicBytes(), id.sigPK) {", "if false {")]),
    ("state: tree structure is not validated", "state.go",
     [("if err := tree.validate(); err != nil {", "if err := error(nil); err != nil {")]),
    ("state: key generation keeps leaf seeds in the state", "state.go",
     [("tree.nodes = []treeNode{root}", "tree.nodes = level")]),
    # ---- sig.go
    ("sig: ML-DSA component is not verified", "sig.go",
     [("if err := mldsa.Verify(pqPK, in, sig[:params.SignatureSize()], nil); err != nil {",
       "if err := func() error { _ = pqPK; return nil }(); err != nil {")]),
    ("sig: Ed25519 component is not verified", "sig.go",
     [("\tif s.hasEd25519() {\n\t\tedPK := ", "\tif s.hasEd25519() && false {\n\t\tedPK := ")]),
    ("sig: purpose is not part of the signed message", "sig.go",
     [("\tb = append(b, purpose)\n", "\t_ = purpose\n")]),
    ("sig: suite is not part of the signed message", "sig.go",
     [("\tb = binary.BigEndian.AppendUint16(b, uint16(s.id))\n\tb = append(b, purpose)\n",
       "\tb = binary.BigEndian.AppendUint16(b, 0*uint16(s.id))\n\tb = append(b, purpose)\n")]),
    # ---- suite.go
    ("suite: hash labels are not suite-separated", "suite.go",
     [("h.Write([]byte{0, byte(s.id >> 8), byte(s.id)})", "h.Write([]byte{0, 0, 0})")]),
    ("suite: X25519 key is derived with the ML-KEM label", "suite.go",
     [("s.kdfInfo(labelLeafX25519, treeID, 0, epoch), x25519KeyLen)", "s.kdfInfo(labelLeafMLKEM, treeID, 0, epoch), x25519KeyLen)")]),
    ("suite: epoch key derivation ignores the epoch", "suite.go",
     [("s.kdfInfo(labelLeafMLKEM, treeID, 0, epoch), mlkem.SeedSize)", "s.kdfInfo(labelLeafMLKEM, treeID, 0, 0), mlkem.SeedSize)")]),
    # ---- store.go
    ("store: old state contents are not overwritten", "store.go",
     [("if err := overwriteAndClose(old); err != nil {", "if err := old.Close(); err != nil {")]),
    ("store: lock is not exclusive", "store.go",
     [("lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)", "lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE, 0o600)")]),
    ("store: leftovers of a crashed update are not destroyed", "store.go",
     [("if err := finishCrashedUpdate(path); err != nil {", "if err := error(nil); err != nil {")]),
    ("store: crash recovery overwrites the live state", "store.go",
     [("if os.SameFile(oldInfo, curInfo) {", "if os.SameFile(oldInfo, curInfo) && false {")]),
    ("store: leftover previous state is unlinked but not overwritten", "store.go",
     [("\treturn wipeFile(oldPath)\n", "\treturn os.Remove(oldPath)\n")]),
    ("store: an update through a symbolic link replaces the link", "store.go",
     [("path, err := filepath.EvalSymlinks(path)", "path, err := path, error(nil)")]),
    ("store: a reader that raced an update reports corruption", "store.go",
     [("if err == nil || !replaced || i == attempts {", "if err == nil || !replaced || i == attempts || true {")]),
    ("store: leftover names are followed when they are links", "store.go",
     [("\tif !info.Mode().IsRegular() {\n\t\treturn os.Remove(path)\n\t}\n", "")]),
    ("store: failed update still rewrites the file", "store.go",
     [("\tif err := fn(st); err != nil {\n\t\treturn err\n\t}\n", "\tif err := fn(st); err != nil {\n\t\treplaceStateFile(path, st)\n\t\treturn err\n\t}\n")]),
    ("store: CreateStateFile overwrites an existing state", "store.go",
     [("f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)\n\tif err != nil {\n\t\treturn err\n\t}\n\tdata := st.Marshal()",
       "f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)\n\tif err != nil {\n\t\treturn err\n\t}\n\tdata := st.Marshal()")]),
    # ---- cmd/keyfall/main.go
    ("cli: -pin is not enforced", "cmd/keyfall/main.go",
     [("if !strings.EqualFold(strings.TrimSpace(*pin), fp) {", "if false {")]),
    ("cli: a stale card is used without complaint", "cmd/keyfall/main.go",
     [("\t\tif card.Epoch() != want {", "\t\tif false {")]),
    ("cli: open streams plaintext to standard output", "cmd/keyfall/main.go",
     [("\tif *outPath == \"-\" {\n\t\treturn usagef(\"-out must be a file", "\tif false {\n\t\treturn usagef(\"-out must be a file")]),
    ("cli: -max-future is not enforced", "cmd/keyfall/main.go",
     [("if int64(epoch)-cur > *maxFuture {", "if false {")]),
    ("cli: -from identities are ignored", "cmd/keyfall/main.go",
     [("opts.TrustedSenders = append(opts.TrustedSenders, id)", "_ = id")]),
    ("cli: -require-signed is ignored", "cmd/keyfall/main.go",
     [("opts := &keyfall.OpenOptions{RequireSigned: *requireSigned}", "opts := &keyfall.OpenOptions{RequireSigned: *requireSigned && false}")]),
    ("cli: failed open leaves partial plaintext in place", "cmd/keyfall/main.go",
     [("\tdefer func() {\n\t\tif err != nil {\n\t\t\ttmp.Close()\n\t\t\tos.Remove(tmp.Name())\n\t\t}\n\t}()\n",
       "\tdefer func() {\n\t\tif err != nil {\n\t\t\ttmp.Close()\n\t\t\tos.Rename(tmp.Name(), path)\n\t\t}\n\t}()\n")]),
    ("cli: dry run really shreds", "cmd/keyfall/main.go",
     [("\tif dryRun {\n", "\tif dryRun && false {\n")]),
    ("cli: advance shreds the retained epochs too", "cmd/keyfall/main.go",
     [("return 0, st.Identity().RetentionStart(now.now(), uint64(*retain)), nil",
       "return 0, st.Identity().RetentionStart(now.now(), 0), nil")]),
    ("cli: a failed keygen leaves files behind", "cmd/keyfall/main.go",
     [("\t\tfor _, p := range created {\n\t\t\tos.Remove(p)\n\t\t}\n", "\t\t_ = created\n")]),
    ("cli: -max-future overflows for large values", "cmd/keyfall/main.go",
     [("if int64(epoch)-cur > *maxFuture {", "if int64(epoch) > cur+*maxFuture {")]),
    ("cli: an interrupted open leaves its temporary file", "cmd/keyfall/main.go",
     [("\t\t\tos.Remove(path)\n\t\t\tcode := 130", "\t\t\tcode := 130")]),
    ("cli: output files ignore the umask", "cmd/keyfall/main.go",
     [("\tstop := removeOnInterrupt(tmp.Name())\n", "\ttmp.Chmod(mode)\n\tstop := removeOnInterrupt(tmp.Name())\n")]),
    ("cli: a shred is reported although the update failed", "cmd/keyfall/main.go",
     [("\t\tn, err = st.Shred(first, end)\n\t\tdone = st\n\t\treturn err\n",
       "\t\tn, err = st.Shred(first, end)\n\t\tdone = st\n\t\tif err == nil {\n\t\t\treport(done, first, end, n, \"shredded\")\n\t\t}\n\t\treturn err\n")]),
    ("cli: range ends are computed with an overflowing duration", "cmd/keyfall/main.go",
     [("\t\t\tid.EpochStart(uint32(r.End)).Format(time.RFC3339))",
       "\t\t\tid.Start().Add(time.Duration(r.End)*id.EpochDuration()).Format(time.RFC3339))")]),
    ("cli: keygen overwrites existing files", "cmd/keyfall/main.go",
     [("\t\tif _, err := os.Lstat(p); err == nil {", "\t\tif false {")]),
    ("cli: keygen does not sync the public files before creating the state", "cmd/keyfall/main.go",
     [("\tif err == nil {\n\t\terr = fsync(f)\n\t}\n", "")]),
    ("cli: keygen does not sync the directory of the public files", "cmd/keyfall/main.go",
     [("\tif err == nil {\n\t\terr = syncDir(filepath.Dir(path))\n\t}\n", "")]),
    ("cli: keygen ignores a failed directory sync", "cmd/keyfall/main.go",
     [("if err := fsync(d); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {",
       "if err := fsync(d); err != nil && false {")]),
]


def run_mutant(m):
    name, rel, edits = m
    work = tempfile.mkdtemp(prefix="kfmut-")
    try:
        dst = os.path.join(work, "keyfall")
        shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        path = os.path.join(dst, rel)
        src = open(path).read()
        for old, new in edits:
            if src.count(old) != 1:
                return name, "INVALID", f"pattern occurs {src.count(old)} times in {rel}: {old[:60]!r}"
            src = src.replace(old, new)
        open(path, "w").write(src)
        env = dict(os.environ, GOFLAGS="-count=1")
        build = subprocess.run(["go", "vet", "./..."], cwd=dst, env=env, capture_output=True, text=True)
        if build.returncode != 0:
            return name, "INVALID", "does not compile or vet:\n" + build.stderr[-600:]
        test = subprocess.run(["go", "test", "./..."], cwd=dst, env=env, capture_output=True, text=True)
        if test.returncode == 0:
            return name, "SURVIVED", ""
        failing = [l.strip() for l in test.stdout.splitlines() if l.startswith("--- FAIL")]
        return name, "killed", ", ".join(sorted({f.split()[2] for f in failing})[:4])
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    args = sys.argv[1:]
    jobs = 2
    if args[:1] == ["-j"]:
        jobs, args = int(args[1]), args[2:]
    todo = [m for m in MUTANTS if not args or any(a in m[0] for a in args)]
    names = [m[0] for m in MUTANTS]
    assert len(names) == len(set(names)), "duplicate mutant names"
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        for name, verdict, detail in pool.map(run_mutant, todo):
            if verdict != "killed":
                bad += 1
            print(f"{verdict:9} {name}" + (f"   [{detail}]" if detail else ""), flush=True)
    print(f"\n{len(todo) - bad} of {len(todo)} mutants killed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
