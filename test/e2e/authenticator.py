"""A software passkey for tests: ES256, "none" attestation, signed with openssl."""
import base64, hashlib, json, os, struct, subprocess, tempfile


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cbor(v):
    def head(major, n):
        if n < 24:
            return bytes([major << 5 | n])
        if n < 256:
            return bytes([major << 5 | 24, n])
        return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    return head(5, len(v)) + b"".join(cbor(k) + cbor(x) for k, x in v.items())


class Passkey:
    def __init__(self):
        fd, self.key = tempfile.mkstemp()
        os.close(fd)
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key], check=True)
        pub = subprocess.run(["openssl", "ec", "-in", self.key, "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        self.x, self.y = pub[-64:-32], pub[-32:]
        self.id = os.urandom(32)
        self.count = 0

    def client_data(self, kind, challenge, origin):
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def response(self, body):
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": body}

    def create(self, options, origin):
        k = options["publicKey"]
        cose = cbor({1: 2, 3: -7, -1: 1, -2: self.x, -3: self.y})
        data = (hashlib.sha256(k["rp"]["id"].encode()).digest() + b"\x45" + struct.pack(">I", 0)
                + bytes(16) + struct.pack(">H", len(self.id)) + self.id + cose)
        return self.response({
            "clientDataJSON": b64(self.client_data("webauthn.create", k["challenge"], origin)),
            "attestationObject": b64(cbor({"fmt": "none", "attStmt": {}, "authData": data}))})

    def get(self, options, origin):
        k = options["publicKey"]
        self.count += 1
        data = hashlib.sha256(k["rpId"].encode()).digest() + b"\x05" + struct.pack(">I", self.count)
        client = self.client_data("webauthn.get", k["challenge"], origin)
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key],
                             input=data + hashlib.sha256(client).digest(), check=True, capture_output=True).stdout
        return self.response({"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig)})
