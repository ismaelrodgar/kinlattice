"""Independent re-implementation of Kinlattice-1 with other people's libraries.

    python3 tests/crossvalidate.py <js.json> <py.json>

Reads the vectors made by tests/interop.mjs, re-derives both identities from their seeds, opens the vault and the
family message, verifies the ML-DSA-87 signature, and then writes its own vault and message for the JavaScript
code to open. Libraries: argon2-cffi, cryptography, pycryptodome, kyber-py, dilithium-py, slh-dsa.
"""
import json
import os
import struct
import sys
from hashlib import sha256

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import ChaCha20_Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dilithium_py.ml_dsa import ML_DSA_87
from kyber_py.ml_kem import ML_KEM_1024
from slhdsa import PublicKey as SlhPublicKey, SecretKey as SlhSecretKey, sha2_192f as SLH
from slhdsa.lowlevel.slhdsa import XMSS, Address

MAGIC = b"KLT1"


def L(s):
    return b"KINLATTICE-1/" + s.encode()


def hkdf(ikm, salt, info, n):
    return HKDF(algorithm=hashes.SHA512(), length=n, salt=salt, info=info).derive(ikm)


def identity(seed):
    def d(info, n):
        return hkdf(seed, b"KINLATTICE-1", info.encode(), n)
    xsk = X25519PrivateKey.from_private_bytes(d("x25519", 32))
    xpk = xsk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    kpk, ksk = ML_KEM_1024.key_derive(d("ml-kem-1024", 64))
    dpk, dsk = ML_DSA_87.key_derive(d("ml-dsa-87", 32))
    s = d("slh-dsa-sha2-192f", 72)  # FIPS 205 slh_keygen_internal(SK.seed, SK.prf, PK.seed)
    n = SLH.n
    sk_seed, sk_prf, pk_seed = s[:n], s[n:2 * n], s[2 * n:]
    root = XMSS(SLH).node(sk_seed, 0, SLH.h_m, pk_seed, Address(SLH.d - 1, 0))
    spk, ssk = pk_seed + root, (sk_seed, sk_prf, pk_seed, root)
    fp = sha256(L("fingerprint") + xpk + kpk + dpk + spk).digest()[:16]
    return dict(xsk=xsk, xpk=xpk, kpk=kpk, ksk=ksk, dpk=dpk, dsk=dsk, spk=spk, ssk=ssk, fp=fp)


def seal(keys, header, plain):
    nx, ng = header[-36:-12], header[-12:]
    c = ChaCha20_Poly1305.new(key=keys[:32], nonce=nx)  # a 24-byte nonce selects XChaCha20-Poly1305
    c.update(header)
    inner, tag = c.encrypt_and_digest(plain)
    return AESGCM(keys[32:64]).encrypt(ng, inner + tag, header)


def open_(keys, header, body):
    nx, ng = header[-36:-12], header[-12:]
    inner = AESGCM(keys[32:64]).decrypt(ng, body, header)
    c = ChaCha20_Poly1305.new(key=keys[:32], nonce=nx)
    c.update(header)
    return c.decrypt_and_verify(inner[:-16], inner[-16:])


def vault_key(password, header):
    m, t, p = struct.unpack(">IBB", header[5:11])
    ikm = hash_secret_raw(password.encode(), header[11:27], time_cost=t, memory_cost=m, parallelism=p,
                          hash_len=32, type=Type.ID, version=19)
    return hkdf(ikm, None, L("vault") + header, 64)


def vault_open(password, block):
    assert block[:5] == MAGIC + b"\x01"
    header = block[:63]
    return open_(vault_key(password, header), header, block[63:])


def vault_make(password, payload, m, t, p):
    header = MAGIC + b"\x01" + struct.pack(">IBB", m, t, p) + os.urandom(16) + os.urandom(24) + os.urandom(12)
    return header + seal(vault_key(password, header), header, payload)


def sig_msg(rfp, sfp, ts, payload):
    return L("signature") + rfp + sfp + ts + payload


def message_open(me, sender, block):
    assert block[:5] == MAGIC + b"\x02"
    header = block[:1641]
    epk, ct = header[5:37], header[37:1605]
    ss_x = me["xsk"].exchange(X25519PublicKey.from_public_bytes(epk))
    ss_k = ML_KEM_1024.decaps(me["ksk"], ct)
    keys = hkdf(ss_k + ss_x, L("hybrid"), header + me["fp"], 64)
    inner = open_(keys, header, block[1641:])
    sfp, ts, siglen = inner[:16], inner[16:24], struct.unpack(">H", inner[24:26])[0]
    sig, sig2 = inner[26:26 + siglen], inner[26 + siglen:26 + siglen + 35664]
    payload = inner[26 + siglen + 35664:]
    assert sfp == sender["fp"], "sender fingerprint"
    m = sig_msg(me["fp"], sfp, ts, payload)
    assert ML_DSA_87.verify(sender["dpk"], m, sig), "ML-DSA-87 signature"
    spk = sender["spk"]
    assert SlhPublicKey((spk[:SLH.n], spk[SLH.n:]), SLH).verify_pure(m, sig2), "SLH-DSA signature"
    return payload, struct.unpack(">Q", ts)[0]


def message_make(sender, recipient, payload, sent_at):
    esk = X25519PrivateKey.generate()
    epk = esk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x = esk.exchange(X25519PublicKey.from_public_bytes(recipient["xpk"]))
    ss_k, ct = ML_KEM_1024.encaps(recipient["kpk"])
    header = MAGIC + b"\x02" + epk + ct + os.urandom(24) + os.urandom(12)
    ts = struct.pack(">Q", sent_at)
    m = sig_msg(recipient["fp"], sender["fp"], ts, payload)
    sig = ML_DSA_87.sign(sender["dsk"], m)
    sig2 = SlhSecretKey(sender["ssk"], SLH).sign_pure(m, randomize=True)
    inner = sender["fp"] + ts + struct.pack(">H", len(sig)) + sig + sig2 + payload
    keys = hkdf(ss_k + ss_x, L("hybrid"), header + recipient["fp"], 64)
    return header + seal(keys, header, inner)


def main(js_file, py_file):
    with open(js_file) as f:
        v = json.load(f)
    h = bytes.fromhex
    A, B = identity(h(v["seedA"])), identity(h(v["seedB"]))
    for name, mine, theirs in (("A", A, v["A"]), ("B", B, v["B"])):
        for k in ("xpk", "kpk", "dpk", "spk", "fp"):
            assert mine[k] == h(theirs[k]), f"identity {name}: {k} differs"
    print("ok - Python derives the same X25519, ML-KEM-1024, ML-DSA-87 and SLH-DSA keys and fingerprints from the seeds")
    payload = h(v["payload"])
    assert vault_open(v["vault"]["password"], h(v["vault"]["block"])) == payload
    print("ok - Python opens the JavaScript vault block (Argon2id, HKDF-SHA-512, AES-256-GCM, XChaCha20-Poly1305)")
    got, ts = message_open(B, A, h(v["message"]["block"]))
    assert got == payload and ts == v["message"]["sentAt"]
    print("ok - Python opens the JavaScript family message and verifies both signatures (ML-DSA-87 and SLH-DSA)")
    bad = bytearray(h(v["message"]["block"]))
    bad[-40] ^= 1
    try:
        message_open(B, A, bytes(bad))
    except Exception:
        print("ok - Python also rejects a tampered message")
    else:
        raise SystemExit("tampered message opened")
    p = v["vault"]["params"]
    sent = v["message"]["sentAt"] + 1
    out = dict(seedA=v["seedA"], seedB=v["seedB"], payload=v["payload"],
               vault=dict(password=v["vault"]["password"],
                          block=vault_make(v["vault"]["password"], payload, p["m"], p["t"], p["p"]).hex()),
               message=dict(block=message_make(A, B, payload, sent).hex(), sentAt=sent))
    with open(py_file, "w") as f:
        json.dump(out, f)
    print("Python vectors written to", py_file)


if __name__ == "__main__":
    main(*sys.argv[1:3])
