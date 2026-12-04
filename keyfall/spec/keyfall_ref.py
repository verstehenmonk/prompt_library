"""Independent reference implementation of Keyfall v1, written from docs/SPEC.md.

This file exists to check the Go implementation, not to be used in production:
it is slow, makes no attempt at constant-time behaviour and does not erase
secrets. It shares no code with the Go implementation and uses different
cryptographic libraries:

    ML-KEM, ML-DSA   kyber-py, dilithium-py (pure Python)
    X25519, Ed25519  cryptography
    AES-256-GCM      cryptography
    SHA-2, SHA-3     hashlib
    HKDF, HPKE       implemented here from RFC 5869 and RFC 9180

Requires:  pip install kyber-py dilithium-py cryptography
"""

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024


class KeyfallError(Exception):
    pass


CHUNK = 65536
TAG = 16
FRAME_DATA, FRAME_LAST, FRAME_SIG = 1, 2, 3
PURPOSE_IDENTITY, PURPOSE_ENVELOPE = 1, 2
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # \./ /^\


@dataclass(frozen=True)
class Suite:
    id: int
    hash_name: str
    nh: int  # hash output length and tree seed length
    kem: object  # ML-KEM parameter set
    hybrid: bool  # X25519 and Ed25519 components present
    kem_pk_len: int
    kem_enc_len: int
    dsa: object  # ML-DSA parameter set
    dsa_pk_len: int
    dsa_sig_len: int
    hpke_kem_id: int
    hpke_kdf_id: int
    hpke_aead_id: int = 0x0002  # AES-256-GCM

    @property
    def sig_pk_len(self):
        return self.dsa_pk_len + (32 if self.hybrid else 0)

    @property
    def sig_len(self):
        return self.dsa_sig_len + (64 if self.hybrid else 0)

    @property
    def identity_tbs_len(self):
        return 36 + self.nh + self.sig_pk_len

    @property
    def identity_len(self):
        return self.identity_tbs_len + self.sig_len

    def new_hash(self):
        return hashlib.new(self.hash_name)

    def labeled(self, label: str):
        """Hash primed with label || 0x00 || u16(suite)."""
        h = self.new_hash()
        h.update(label.encode() + b"\x00" + struct.pack(">H", self.id))
        return h

    def H(self, label: str, *parts: bytes) -> bytes:
        h = self.labeled(label)
        for p in parts:
            h.update(p)
        return h.digest()

    def expand(self, prk: bytes, info: bytes, n: int) -> bytes:
        """HKDF-Expand (RFC 5869)."""
        out, prev, ctr = b"", b"", 1
        while len(out) < n:
            prev = hmac.new(prk, prev + info + bytes([ctr]), self.hash_name).digest()
            out += prev
            ctr += 1
        return out[:n]

    def extract(self, salt: bytes, ikm: bytes) -> bytes:
        """HKDF-Extract (RFC 5869)."""
        return hmac.new(salt or bytes(self.nh), ikm, self.hash_name).digest()

    def kdf_info(self, label: str, tree_id: bytes, height: int, index: int) -> bytes:
        return label.encode() + b"\x00" + struct.pack(">H", self.id) + tree_id + struct.pack(">BI", height, index)


SUITES = {
    1: Suite(1, "sha256", 32, ML_KEM_768, True, 1184 + 32, 1088 + 32, ML_DSA_65, 1952, 3309, 0x647A, 0x0001),
    2: Suite(2, "sha384", 48, ML_KEM_1024, False, 1568, 1568, ML_DSA_87, 2592, 4627, 0x0042, 0x0002),
}


# ---------------------------------------------------------------- signatures


def sig_input(s: Suite, purpose: int, msg: bytes) -> bytes:
    return b"Keyfall-v1 signature\x00" + struct.pack(">HB", s.id, purpose) + msg


def verify_sig(s: Suite, pk: bytes, purpose: int, msg: bytes, sig: bytes) -> bool:
    if len(pk) != s.sig_pk_len or len(sig) != s.sig_len:
        return False
    m = sig_input(s, purpose, msg)
    if not s.dsa.verify(pk[: s.dsa_pk_len], m, sig[: s.dsa_sig_len]):
        return False
    if s.hybrid:
        try:
            Ed25519PublicKey.from_public_bytes(pk[s.dsa_pk_len :]).verify(sig[s.dsa_sig_len :], m)
        except Exception:
            return False
    return True


def sign(s: Suite, mldsa_seed: bytes, ed_seed: bytes, purpose: int, msg: bytes) -> bytes:
    m = sig_input(s, purpose, msg)
    _, sk = s.dsa.key_derive(mldsa_seed)
    sig = s.dsa.sign(sk, m)
    if s.hybrid:
        sig += Ed25519PrivateKey.from_private_bytes(ed_seed).sign(m)
    return sig


def sig_public_key(s: Suite, mldsa_seed: bytes, ed_seed: bytes) -> bytes:
    pk, _ = s.dsa.key_derive(mldsa_seed)
    if s.hybrid:
        pk += Ed25519PrivateKey.from_private_bytes(ed_seed).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    return pk


# ------------------------------------------------------------------ identity


@dataclass
class Identity:
    suite: Suite
    depth: int
    epoch_seconds: int
    start: int
    tree_id: bytes
    root: bytes
    sig_pk: bytes
    raw: bytes
    fingerprint: bytes

    @property
    def epochs(self):
        return 1 << self.depth


def parse_identity_prefix(b: bytes):
    """Parses and verifies the identity at the start of b; returns (identity, rest)."""
    if len(b) < 36 or b[:4] != b"KFID":
        raise KeyfallError("not an identity")
    if b[4] != 1:
        raise KeyfallError("unsupported identity version")
    (suite_id,) = struct.unpack(">H", b[5:7])
    if suite_id not in SUITES:
        raise KeyfallError("unsupported suite")
    s = SUITES[suite_id]
    if len(b) < s.identity_len:
        raise KeyfallError("identity truncated")
    raw, rest = b[: s.identity_len], b[s.identity_len :]
    depth = raw[7]
    epoch_seconds, start = struct.unpack(">IQ", raw[8:20])
    if not 1 <= depth <= 16 or epoch_seconds == 0 or start > 1 << 40:
        raise KeyfallError("identity field out of range")
    tbs, sig = raw[: s.identity_tbs_len], raw[s.identity_tbs_len :]
    ident = Identity(
        suite=s,
        depth=depth,
        epoch_seconds=epoch_seconds,
        start=start,
        tree_id=raw[20:36],
        root=raw[36 : 36 + s.nh],
        sig_pk=raw[36 + s.nh : s.identity_tbs_len],
        raw=raw,
        fingerprint=s.H("Keyfall-v1 identity fingerprint", tbs),
    )
    if not verify_sig(s, ident.sig_pk, PURPOSE_IDENTITY, tbs, sig):
        raise KeyfallError("identity self-signature")
    return ident, rest


def parse_identity(b: bytes) -> Identity:
    ident, rest = parse_identity_prefix(b)
    if rest:
        raise KeyfallError("trailing bytes after identity")
    return ident


# -------------------------------------------------------------------- merkle


def merkle_leaf(s: Suite, tree_id: bytes, epoch: int, pk: bytes) -> bytes:
    return s.H("Keyfall-v1 merkle leaf", tree_id, struct.pack(">I", epoch), pk)


def merkle_node(s: Suite, tree_id: bytes, height: int, index: int, left: bytes, right: bytes) -> bytes:
    return s.H("Keyfall-v1 merkle node", tree_id, struct.pack(">BI", height, index), left, right)


def merkle_root(s: Suite, tree_id: bytes, leaves: list) -> bytes:
    level, height = leaves, 1
    while len(level) > 1:
        level = [merkle_node(s, tree_id, height, i, level[2 * i], level[2 * i + 1]) for i in range(len(level) // 2)]
        height += 1
    return level[0]


def merkle_root_from_proof(s: Suite, tree_id: bytes, depth: int, index: int, leaf: bytes, proof: bytes) -> bytes:
    if len(proof) != depth * s.nh:
        raise KeyfallError("proof length")
    cur, idx = leaf, index
    for h in range(1, depth + 1):
        sib = proof[(h - 1) * s.nh : h * s.nh]
        left, right = (sib, cur) if idx & 1 else (cur, sib)
        idx >>= 1
        cur = merkle_node(s, tree_id, h, idx, left, right)
    return cur


@dataclass
class Card:
    identity: Identity
    epoch: int
    pk: bytes


def parse_card(b: bytes) -> Card:
    if b[:4] != b"KFEC":
        raise KeyfallError("not a card")
    ident, rest = parse_identity_prefix(b[4:])
    s = ident.suite
    if len(rest) != 4 + s.kem_pk_len + ident.depth * s.nh:
        raise KeyfallError("card length")
    (epoch,) = struct.unpack(">I", rest[:4])
    if epoch >= ident.epochs:
        raise KeyfallError("card epoch out of range")
    pk, proof = rest[4 : 4 + s.kem_pk_len], rest[4 + s.kem_pk_len :]
    leaf = merkle_leaf(s, ident.tree_id, epoch, pk)
    if merkle_root_from_proof(s, ident.tree_id, ident.depth, epoch, leaf, proof) != ident.root:
        raise KeyfallError("epoch key is not committed to by the identity")
    return Card(ident, epoch, pk)


def parse_bundle(b: bytes):
    """Returns (identity, [epoch public keys]) after checking the commitment."""
    if b[:4] != b"KFBN":
        raise KeyfallError("not a bundle")
    ident, rest = parse_identity_prefix(b[4:])
    s = ident.suite
    if len(rest) != ident.epochs * s.kem_pk_len:
        raise KeyfallError("bundle length")
    keys = [rest[i * s.kem_pk_len : (i + 1) * s.kem_pk_len] for i in range(ident.epochs)]
    leaves = [merkle_leaf(s, ident.tree_id, e, k) for e, k in enumerate(keys)]
    if merkle_root(s, ident.tree_id, leaves) != ident.root:
        raise KeyfallError("bundle keys are not committed to by the identity")
    return ident, keys


# --------------------------------------------------------------------- state


@dataclass
class State:
    identity: Identity
    mldsa_seed: bytes
    ed_seed: bytes
    nodes: list  # (height, index, seed), sorted and disjoint

    def leaf_seed(self, epoch: int) -> bytes:
        s, ident = self.identity.suite, self.identity
        for height, index, seed in self.nodes:
            if index << height <= epoch < (index + 1) << height:
                while height > 0:
                    height -= 1
                    index = epoch >> height
                    seed = s.expand(seed, s.kdf_info("Keyfall-v1 tree node", ident.tree_id, height, index), s.nh)
                return seed
        raise KeyfallError("epoch shredded")

    def epoch_key(self, epoch: int):
        """Returns (public key bytes, private key material) of an epoch."""
        return derive_epoch_key(self.identity.suite, self.identity.tree_id, epoch, self.leaf_seed(epoch))


def derive_epoch_key(s: Suite, tree_id: bytes, epoch: int, leaf: bytes):
    mlkem_seed = s.expand(leaf, s.kdf_info("Keyfall-v1 leaf ML-KEM seed", tree_id, 0, epoch), 64)
    ek, dk = s.kem.key_derive(mlkem_seed)
    if not s.hybrid:
        return ek, (dk, None)
    x_sk = s.expand(leaf, s.kdf_info("Keyfall-v1 leaf X25519 key", tree_id, 0, epoch), 32)
    x = X25519PrivateKey.from_private_bytes(x_sk)
    x_pk = x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return ek + x_pk, (dk, x)


def parse_state(b: bytes) -> State:
    if b[:4] != b"KFST" or b[4] != 1:
        raise KeyfallError("not a state file")
    ident, rest = parse_identity_prefix(b[5:])
    s = ident.suite
    if s.H("Keyfall-v1 state checksum", b[: -s.nh]) != b[-s.nh :]:
        raise KeyfallError("state checksum")
    rest = rest[: -s.nh]
    mldsa_seed, rest = rest[:32], rest[32:]
    ed_seed = b""
    if s.hybrid:
        ed_seed, rest = rest[:32], rest[32:]
    if sig_public_key(s, mldsa_seed, ed_seed) != ident.sig_pk:
        raise KeyfallError("state signing key does not match its identity")
    (count,) = struct.unpack(">I", rest[:4])
    rest = rest[4:]
    if len(rest) != count * (5 + s.nh):
        raise KeyfallError("state node table")
    nodes, prev_end = [], 0
    for i in range(count):
        rec = rest[i * (5 + s.nh) : (i + 1) * (5 + s.nh)]
        height, index = struct.unpack(">BI", rec[:5])
        if height > ident.depth or index >= 1 << (ident.depth - height) or index << height < prev_end:
            raise KeyfallError("state node")
        prev_end = (index + 1) << height
        nodes.append((height, index, rec[5:]))
    return State(ident, mldsa_seed, ed_seed, nodes)


# ---------------------------------------------------------------------- HPKE


class HPKEContext:
    """RFC 9180 base-mode context with HKDF and AES-256-GCM."""

    def __init__(self, s: Suite, shared_secret: bytes, info: bytes):
        self.s = s
        self.suite_id = b"HPKE" + struct.pack(">HHH", s.hpke_kem_id, s.hpke_kdf_id, s.hpke_aead_id)
        psk_id_hash = self._extract(b"", b"psk_id_hash", b"")
        info_hash = self._extract(b"", b"info_hash", info)
        ks_context = b"\x00" + psk_id_hash + info_hash
        secret = self._extract(shared_secret, b"secret", b"")
        self.aead = AESGCM(self._expand(secret, b"key", ks_context, 32))
        self.base_nonce = self._expand(secret, b"base_nonce", ks_context, 12)
        self.seq = 0

    def _extract(self, salt, label, ikm):
        return self.s.extract(salt, b"HPKE-v1" + self.suite_id + label + ikm)

    def _expand(self, prk, label, info, n):
        return self.s.expand(prk, struct.pack(">H", n) + b"HPKE-v1" + self.suite_id + label + info, n)

    def _nonce(self):
        seq = self.seq.to_bytes(12, "big")
        self.seq += 1
        return bytes(a ^ b for a, b in zip(self.base_nonce, seq))

    def seal(self, aad: bytes, pt: bytes) -> bytes:
        return self.aead.encrypt(self._nonce(), pt, aad)

    def open(self, aad: bytes, ct: bytes) -> bytes:
        try:
            return self.aead.decrypt(self._nonce(), ct, aad)
        except Exception:
            raise KeyfallError("envelope authentication failed")


def xwing_combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def kem_encap(s: Suite, pk: bytes):
    """Returns (shared secret, enc)."""
    if not s.hybrid:
        ss, ct = s.kem.encaps(pk)
        return ss, ct
    pk_m, pk_x = pk[:1184], pk[1184:]
    ss_m, ct_m = s.kem.encaps(pk_m)
    eph = X25519PrivateKey.generate()
    ct_x = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(pk_x))
    return xwing_combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def kem_decap(s: Suite, priv, pk: bytes, enc: bytes) -> bytes:
    dk, x = priv
    if not s.hybrid:
        return s.kem.decaps(dk, enc)
    ct_m, ct_x = enc[:1088], enc[1088:]
    ss_m = s.kem.decaps(dk, ct_m)
    ss_x = x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    return xwing_combine(ss_m, ss_x, ct_x, pk[1184:])


# ------------------------------------------------------------------ envelope


def hpke_info(s: Suite, header_prefix: bytes, ek_hash: bytes) -> bytes:
    return b"Keyfall-v1 HPKE info\x00" + header_prefix + ek_hash


def envelope_sig_message(s: Suite, header: bytes, ek_hash: bytes, sender_fp: bytes, size: int, digest: bytes) -> bytes:
    return s.H("Keyfall-v1 envelope header", header) + ek_hash + sender_fp + struct.pack(">Q", size) + digest


def envelope_id(env: bytes) -> bytes:
    """The envelope identifier: the labelled hash of the complete header."""
    if len(env) < 8 or env[:4] != b"KFEV" or env[4] != 1:
        raise KeyfallError("not an envelope")
    suite_id = struct.unpack(">H", env[5:7])[0]
    if suite_id not in SUITES:
        raise KeyfallError("unsupported suite")
    s = SUITES[suite_id]
    header_len = 8 + s.nh + 4 + s.kem_enc_len
    if len(env) < header_len:
        raise KeyfallError("envelope truncated")
    return s.H("Keyfall-v1 envelope header", env[:header_len])


def seal(card: Card, plaintext: bytes, signer: State = None) -> bytes:
    ident, s = card.identity, card.identity.suite
    if signer is not None and signer.identity.suite is not s:
        raise KeyfallError("signer and recipient use different suites")
    flags = 1 if signer else 0
    prefix = b"KFEV\x01" + struct.pack(">HB", s.id, flags) + ident.fingerprint + struct.pack(">I", card.epoch)
    ek_hash = s.H("Keyfall-v1 epoch key", card.pk)
    ss, enc = kem_encap(s, card.pk)
    ctx = HPKEContext(s, ss, hpke_info(s, prefix, ek_hash))
    header = prefix + enc
    out = [header]

    def frame(typ: int, pt: bytes):
        ct = ctx.seal(bytes([typ]), pt)
        out.append(bytes([typ]) + struct.pack(">I", len(ct)) + ct)

    chunks = [plaintext[i : i + CHUNK] for i in range(0, len(plaintext), CHUNK)] or [b""]
    for c in chunks[:-1]:
        frame(FRAME_DATA, c)
    frame(FRAME_LAST, chunks[-1])
    if signer:
        digest = s.labeled("Keyfall-v1 payload")
        digest.update(plaintext)
        msg = envelope_sig_message(s, header, ek_hash, signer.identity.fingerprint, len(plaintext), digest.digest())
        sig = sign(s, signer.mldsa_seed, signer.ed_seed, PURPOSE_ENVELOPE, msg)
        frame(FRAME_SIG, signer.identity.raw + sig)
    return b"".join(out)


def open_envelope(state: State, env: bytes):
    """Returns (plaintext, sender identity or None, epoch)."""
    ident, s = state.identity, state.identity.suite
    if len(env) < 8:
        raise KeyfallError("envelope truncated")
    if env[:4] != b"KFEV":
        raise KeyfallError("not an envelope")
    if env[4] != 1:
        raise KeyfallError("unsupported envelope version")
    suite_id, flags = struct.unpack(">HB", env[5:8])
    if suite_id not in SUITES or flags & ~1:
        raise KeyfallError("unsupported suite or flags")
    signed = bool(flags & 1)
    prefix_len = 8 + s.nh + 4
    header_len = prefix_len + s.kem_enc_len
    if suite_id != s.id or env[8 : 8 + s.nh] != ident.fingerprint:
        raise KeyfallError("envelope is addressed to a different identity")
    if len(env) < header_len:
        raise KeyfallError("envelope truncated")
    header = env[:header_len]
    (epoch,) = struct.unpack(">I", header[8 + s.nh : prefix_len])
    if epoch >= ident.epochs:
        raise KeyfallError("epoch out of range")

    pk, priv = state.epoch_key(epoch)
    ek_hash = s.H("Keyfall-v1 epoch key", pk)
    try:
        ss = kem_decap(s, priv, pk, header[prefix_len:])
    except Exception:
        raise KeyfallError("envelope authentication failed")
    ctx = HPKEContext(s, ss, hpke_info(s, header[:prefix_len], ek_hash))

    pos = header_len
    plaintext = b""
    seen_data = seen_last = False
    sender = None
    while True:
        if len(env) - pos < 5:
            raise KeyfallError("envelope truncated")
        typ, n = env[pos], struct.unpack(">I", env[pos + 1 : pos + 5])[0]
        pos += 5
        if typ == FRAME_DATA:
            ok = not seen_last and n == CHUNK + TAG
        elif typ == FRAME_LAST:
            ok = not seen_last and TAG <= n <= CHUNK + TAG
        elif typ == FRAME_SIG:
            ok = seen_last and signed and n == s.identity_len + s.sig_len + TAG
        else:
            ok = False
        if not ok:
            raise KeyfallError("unexpected frame")
        if len(env) - pos < n:
            raise KeyfallError("envelope truncated")
        pt = ctx.open(bytes([typ]), env[pos : pos + n])
        pos += n
        if typ == FRAME_DATA:
            seen_data = True
            plaintext += pt
        elif typ == FRAME_LAST:
            if not pt and seen_data:
                raise KeyfallError("empty final frame after data")
            seen_last = True
            plaintext += pt
            if not signed:
                break
        else:
            sender, sig = parse_identity_prefix(pt)
            if sender.suite is not s or len(sig) != s.sig_len:
                raise KeyfallError("sender suite")
            digest = s.labeled("Keyfall-v1 payload")
            digest.update(plaintext)
            msg = envelope_sig_message(s, header, ek_hash, sender.fingerprint, len(plaintext), digest.digest())
            if not verify_sig(s, sender.sig_pk, PURPOSE_ENVELOPE, msg, sig):
                raise KeyfallError("envelope signature")
            break
    if pos != len(env):
        raise KeyfallError("data after the final frame")
    return plaintext, sender, epoch
