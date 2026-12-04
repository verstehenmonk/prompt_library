#!/usr/bin/env python3
"""Cross-checks the Go implementation against the independent Python reference.

Part 1 recomputes testdata/vectors.json from its inputs with the Python
reference and different cryptographic libraries.

Part 2 runs the Go command-line tool and the Python reference against each
other in both directions:

    Go keygen    -> Python re-derives every epoch key and the Merkle root
    Go seal      -> Python open
    Python seal  -> Go open
    Go shred     -> Python confirms the shredded epochs are underivable

Usage:  python3 spec/crosscheck.py [path/to/keyfall-binary]
If no binary is given, only part 1 runs.
"""

import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import keyfall_ref as kf  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
checks = 0


def check(cond, what):
    global checks
    checks += 1
    if not cond:
        print(f"FAIL: {what}")
        sys.exit(1)


def expect_error(fn, what):
    try:
        fn()
    except kf.KeyfallError:
        check(True, what)
        return
    check(False, what + " (no error raised)")


def root_node_seed(s, tree_id, root_seed, depth, height, index):
    """Seed of node (height, index), derived from the root seed."""
    seed = root_seed
    for h in range(depth, height, -1):
        idx = index >> (h - 1 - height)
        seed = s.expand(seed, s.kdf_info("Keyfall-v1 tree node", tree_id, h - 1, idx), s.nh)
    return seed


def part1_vectors():
    with open(os.path.join(HERE, "..", "testdata", "vectors.json")) as f:
        data = json.load(f)
    for v in data["vectors"]:
        s = kf.SUITES[v["suite"]]
        hx = bytes.fromhex
        tree_id, root_seed, depth = hx(v["tree_id"]), hx(v["root_seed"]), v["depth"]
        n = 1 << depth

        # Every per-epoch derivation, from the root seed.
        pks, leaves = [], []
        for e in range(n):
            leaf = root_node_seed(s, tree_id, root_seed, depth, 0, e)
            check(leaf == hx(v["leaf_seeds"][e]), f"suite {s.id} leaf seed {e}")
            mlkem_seed = s.expand(leaf, s.kdf_info("Keyfall-v1 leaf ML-KEM seed", tree_id, 0, e), 64)
            check(mlkem_seed == hx(v["mlkem_seeds"][e]), f"suite {s.id} ML-KEM seed {e}")
            if s.hybrid:
                x_sk = s.expand(leaf, s.kdf_info("Keyfall-v1 leaf X25519 key", tree_id, 0, e), 32)
                check(x_sk == hx(v["x25519_keys"][e]), f"suite {s.id} X25519 key {e}")
            pk, _ = kf.derive_epoch_key(s, tree_id, e, leaf)
            check(pk == hx(v["epoch_public_keys"][e]), f"suite {s.id} epoch public key {e}")
            pks.append(pk)
            leaves.append(kf.merkle_leaf(s, tree_id, e, pk))
            check(leaves[-1] == hx(v["merkle_leaves"][e]), f"suite {s.id} merkle leaf {e}")

        root = kf.merkle_root(s, tree_id, leaves)
        check(root == hx(v["merkle_root"]), f"suite {s.id} merkle root")

        sig_pk = kf.sig_public_key(s, hx(v["mldsa_seed"]), hx(v.get("ed25519_seed", "")))
        check(sig_pk == hx(v["sig_public_key"]), f"suite {s.id} signature public key")

        import struct

        tbs = (
            b"KFID\x01"
            + struct.pack(">HBIQ", s.id, depth, v["epoch_seconds"], v["start"])
            + tree_id
            + root
            + sig_pk
        )
        check(tbs == hx(v["identity_tbs"]), f"suite {s.id} identity TBS")
        fp = s.H("Keyfall-v1 identity fingerprint", tbs)
        check(fp == hx(v["fingerprint"]), f"suite {s.id} fingerprint")

        # Stored objects verify.
        ident = kf.parse_identity(hx(v["identity"]))
        check(ident.fingerprint == fp and ident.root == root, f"suite {s.id} identity parses")
        card = kf.parse_card(hx(v["card"]))
        check(card.epoch == v["card_epoch"] and card.pk == pks[card.epoch], f"suite {s.id} card parses")
        state = kf.parse_state(hx(v["state"]))
        check(state.nodes == [(depth, 0, root_seed)], f"suite {s.id} state holds exactly the root")

        # Stored envelopes open.
        for ev in v["envelopes"]:
            pt, sender, epoch = kf.open_envelope(state, hx(ev["envelope"]))
            check(pt == hx(ev["plaintext"]) and epoch == ev["epoch"], f"suite {s.id} envelope {ev['name']}")
            check((sender is not None) == ev["signed"], f"suite {s.id} envelope {ev['name']} signed flag")
            if sender:
                check(sender.fingerprint == fp, f"suite {s.id} envelope {ev['name']} sender")

        # The shredded state: live epochs derive the same keys, shredded do not.
        after = kf.parse_state(hx(v["state_after_shred"]["state"]))
        first, end = v["state_after_shred"]["first"], v["state_after_shred"]["end"]
        for e in range(n):
            if first <= e < end:
                expect_error(lambda e=e: after.leaf_seed(e), f"suite {s.id} shredded epoch {e} is underivable")
            else:
                check(after.epoch_key(e)[0] == pks[e], f"suite {s.id} live epoch {e} after shred")
        # No ancestor seed of a shredded leaf is present in the shredded state.
        raw = hx(v["state_after_shred"]["state"])
        for e in range(first, end):
            for h in range(depth + 1):
                seed = root_node_seed(s, tree_id, root_seed, depth, h, e >> h)
                check(seed not in raw, f"suite {s.id} shredded state leaks ancestor ({h},{e >> h})")
    print(f"part 1: test vectors reproduced by the Python reference ({checks} checks)")


def run(binary, *args, stdin=None, ok=True):
    p = subprocess.run([binary, *args], input=stdin, capture_output=True)
    if ok and p.returncode != 0:
        print(f"FAIL: keyfall {' '.join(args)}\n{p.stderr.decode()}")
        sys.exit(1)
    return p


def part2_interop(binary):
    start = "2027-01-15T08:00:00Z"
    now = "2027-01-15T13:30:00Z"  # epoch 5 with 1h epochs
    sizes = [0, 1, 1000, kf.CHUNK - 1, kf.CHUNK, kf.CHUNK + 1, 2 * kf.CHUNK, 2 * kf.CHUNK + 17]
    before = checks
    for suite_name in ("hybrid", "cnsa2"):
        with tempfile.TemporaryDirectory() as d:
            p = lambda name: os.path.join(d, name)  # noqa: E731
            for who in ("alice", "bob"):
                run(binary, "keygen", "-suite", suite_name, "-depth", "5", "-epoch", "1h", "-start", start,
                    "-state", p(who + ".state"), "-bundle", p(who + ".bundle"), "-identity", p(who + ".id"))
            read = lambda name: open(p(name), "rb").read()  # noqa: E731

            # Go keygen -> Python: the bundle commits to exactly the keys the
            # state derives.
            alice = kf.parse_state(read("alice.state"))
            bob = kf.parse_state(read("bob.state"))
            ident, keys = kf.parse_bundle(read("alice.bundle"))
            check(ident.fingerprint == alice.identity.fingerprint, f"{suite_name}: bundle and state identity")
            for e in range(ident.epochs):
                check(alice.epoch_key(e)[0] == keys[e], f"{suite_name}: epoch {e} key re-derived in Python")
            fp = run(binary, "fingerprint", p("alice.bundle")).stdout.decode().strip()
            check(fp == ident.fingerprint.hex(), f"{suite_name}: fingerprint")

            run(binary, "card", "-bundle", p("alice.bundle"), "-out", p("alice.card"), "-now", now)
            card = kf.parse_card(read("alice.card"))
            check(card.epoch == 5 and card.pk == keys[5], f"{suite_name}: Go card verified in Python")

            for size in sizes:
                msg = os.urandom(size)
                open(p("msg"), "wb").write(msg)
                for signed in (False, True):
                    tag = f"{suite_name} size={size} signed={signed}"
                    # Go seal -> Python open.
                    args = ["seal", "-to", p("alice.card"), "-pin", fp, "-in", p("msg"), "-out", p("go.kf"), "-now", now]
                    if signed:
                        args += ["-sign", p("bob.state")]
                    run(binary, *args)
                    pt, sender, epoch = kf.open_envelope(alice, read("go.kf"))
                    check(pt == msg and epoch == 5, f"{tag}: Go seal -> Python open")
                    inspected = run(binary, "inspect", p("go.kf")).stdout.decode()
                    check(f"id:           {kf.envelope_id(read('go.kf')).hex()}\n" in inspected, f"{tag}: envelope ID of a Go envelope")
                    check((sender is not None) == signed, f"{tag}: sender presence")
                    if signed:
                        check(sender.fingerprint == bob.identity.fingerprint, f"{tag}: sender identity")

                    # Python seal -> Go open.
                    env = kf.seal(card, msg, bob if signed else None)
                    open(p("py.kf"), "wb").write(env)
                    args = ["open", "-state", p("alice.state"), "-in", p("py.kf"), "-out", p("out")]
                    if signed:
                        args += ["-from", p("bob.id")]
                    res = run(binary, *args)
                    check(read("out") == msg, f"{tag}: Python seal -> Go open")
                    check(f"envelope id {kf.envelope_id(env).hex()}\n" in res.stderr.decode(), f"{tag}: envelope ID of a Python envelope")
                    if signed:
                        check(bob.identity.fingerprint.hex() in res.stderr.decode(), f"{tag}: Go reports the sender")
                    os.remove(p("out"))

            # A Python-made envelope with a wrong signature is rejected by Go.
            env = bytearray(kf.seal(card, b"forged", bob))
            good = bytes(env)
            mallory = kf.State(bob.identity, os.urandom(32), os.urandom(32) if bob.ed_seed else b"", [])
            forged = kf.seal(card, b"forged", mallory)  # bob's identity, someone else's key
            open(p("forged.kf"), "wb").write(forged)
            res = run(binary, "open", "-state", p("alice.state"), "-in", p("forged.kf"), "-out", p("out"), ok=False)
            check(res.returncode != 0 and b"signature" in res.stderr and not os.path.exists(p("out")),
                  f"{suite_name}: Go rejects a forged signature made in Python")
            expect_error(lambda: kf.open_envelope(alice, forged), f"{suite_name}: Python rejects it too")
            # Each implementation rejects every single-bit corruption the
            # other one rejects (sampled).
            for i in range(0, len(good), max(1, len(good) // 40)):
                bad = bytearray(good)
                bad[i] ^= 0x04
                open(p("bad.kf"), "wb").write(bad)
                res = run(binary, "open", "-state", p("alice.state"), "-in", p("bad.kf"), "-out", p("out"), ok=False)
                check(res.returncode != 0 and not os.path.exists(p("out")), f"{suite_name}: Go rejects corruption at {i}")
                expect_error(lambda: kf.open_envelope(alice, bytes(bad)), f"{suite_name}: Python rejects corruption at {i}")

            # Go shred -> Python: shredded epochs are underivable from the new
            # state file, live ones are unchanged.
            run(binary, "seal", "-to", p("alice.card"), "-pin", fp, "-in", p("msg"), "-out", p("old.kf"), "-now", now)
            run(binary, "advance", "-state", p("alice.state"), "-retain", "1", "-now", "2027-01-15T20:10:00Z")  # epoch 12
            shredded = kf.parse_state(read("alice.state"))
            for e in range(ident.epochs):
                if e < 11:
                    expect_error(lambda e=e: shredded.leaf_seed(e), f"{suite_name}: epoch {e} underivable after Go shred")
                else:
                    check(shredded.epoch_key(e)[0] == keys[e], f"{suite_name}: epoch {e} intact after Go shred")
            raw = read("alice.state")
            for height, index, seed in alice.nodes:  # the pre-shred root
                check(seed not in raw, f"{suite_name}: old root seed absent from the new state file")
            expect_error(lambda: kf.open_envelope(shredded, read("old.kf")), f"{suite_name}: Python cannot open a shredded epoch")
            res = run(binary, "open", "-state", p("alice.state"), "-in", p("old.kf"), "-out", p("out"), ok=False)
            check(res.returncode != 0 and b"shredded" in res.stderr, f"{suite_name}: Go cannot open a shredded epoch")
    print(f"part 2: Go and Python interoperate in both directions ({checks - before} checks)")


if __name__ == "__main__":
    part1_vectors()
    if len(sys.argv) > 1:
        part2_interop(sys.argv[1])
    else:
        print("part 2 skipped: no keyfall binary given")
    print("OK")
