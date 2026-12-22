"""Make webauthn/testdata/vectors-openssl.json with OpenSSL, an implementation other than Go's standard library.

Run: python gen_vectors.py vectors-openssl.json, with the openssl command (3.x) on PATH and Python 3's standard
library only. It is not part of the build or the tests; the tests read only the JSON.

Each run makes new throwaway keys, one per algorithm (ES256 on P-256, EdDSA on Ed25519, RS256 with a 2048-bit RSA
key), in a temporary folder that is deleted at the end: no private key is kept or written anywhere else. For each
key it writes one assertion as a browser would: authenticator data (SHA-256 of the RP ID, the flags user present
and user verified, a counter), client data in the browsers' key order, and OpenSSL's signature over
authenticatorData || SHA-256(clientDataJSON). It checks each signature with OpenSSL before writing the file.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

RP_ID = "passkey.example.test"
ORIGIN = "https://" + RP_ID
FLAGS = 0x01 | 0x04  # user present, user verified
COUNT = 7

ALGS = [
    # name, COSE id, genpkey arguments, challenge length
    ("ES256", -7, ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], 32),
    ("EdDSA", -8, ["-algorithm", "ED25519"], 41),
    ("RS256", -257, ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], 16),
]


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, check=True).stdout


def vector(tmp, name, alg, genargs, chlen):
    priv = os.path.join(tmp, name + ".pem")
    pub = os.path.join(tmp, name + ".pub.pem")
    msg = os.path.join(tmp, name + ".msg")
    sig = os.path.join(tmp, name + ".sig")
    openssl("genpkey", *genargs, "-out", priv)
    openssl("pkey", "-in", priv, "-pubout", "-out", pub)
    spki = openssl("pkey", "-in", priv, "-pubout", "-outform", "DER")

    challenge = os.urandom(chlen)
    auth = hashlib.sha256(RP_ID.encode()).digest() + bytes([FLAGS]) + COUNT.to_bytes(4, "big")
    client = ('{"type":"webauthn.get","challenge":"' + b64(challenge) + '","origin":"' + ORIGIN +
              '","crossOrigin":false}').encode()
    with open(msg, "wb") as f:
        f.write(auth + hashlib.sha256(client).digest())

    if name == "EdDSA":
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", priv, "-in", msg, "-out", sig)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", msg, "-sigfile", sig)
    else:  # ES256: ECDSA over SHA-256, DER signature; RS256: PKCS #1 v1.5 over SHA-256
        openssl("dgst", "-sha256", "-sign", priv, "-out", sig, msg)
        openssl("dgst", "-sha256", "-verify", pub, "-signature", sig, msg)
    with open(sig, "rb") as f:
        signature = f.read()

    return {
        "name": name, "alg": alg, "rp_id": RP_ID, "origin": ORIGIN, "challenge": b64(challenge),
        "flags": FLAGS, "sign_count": COUNT, "public_key_spki": b64(spki),
        "authenticator_data": b64(auth), "client_data_json": b64(client), "signature": b64(signature),
    }


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python gen_vectors.py vectors-openssl.json")
    made_by = openssl("version").decode().strip()
    with tempfile.TemporaryDirectory() as tmp:
        out = [vector(tmp, *a) for a in ALGS]
    for v in out:
        v["made_by"] = made_by
    with open(sys.argv[1], "w", newline="\n") as f:
        json.dump(out, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
