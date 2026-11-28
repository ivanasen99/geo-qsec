#!/usr/bin/env python3
"""
GEO-QSEC virtual trusted node (node-01). Runs as the optional `node-01` container (or by hand).

One run = one secure exchange:
  1. node-01 generates an ML-KEM-768 key pair and asks Geo-KMS for a hybrid key for 'dashboard'
  2. Geo-KMS checks location + Galileo OSNMA, then returns key_ID, ML-KEM ciphertext, K_QKD, C_geo
  3. node-01 decapsulates, derives K_session = HKDF(K_QKD || K_PQC, C_geo), encrypts a message (AES-256-GCM)
  4. the receiver ('dashboard') fetches the same key with ETSI 014 dec_keys and decrypts

  python node.py                       # one exchange against http://localhost:8000
  python node.py --kms http://localhost:8000 --loop 10   # every 10 s
  python node.py --plain               # plain ETSI 014 enc_keys (no ML-KEM), if liboqs is missing
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"GEO-QSEC v1") -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


TOKEN = os.environ.get("GEOKMS_TOKEN", "")


def call(method, url, sae_id, body=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {"X-SAE-ID": sae_id, "X-Client-Time": str(time.time()), "Content-Type": "application/json"}
    if TOKEN:
        headers["X-Token"] = TOKEN
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read() or b"{}"
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"detail": raw.decode(errors="replace")[:300]}


def fp(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def exchange(kms, master, slave, plain, message):
    print(f"\n=== {time.strftime('%H:%M:%S')}  {master} -> {slave} ===")
    if plain:
        code, resp = call("GET", f"{kms}/api/v1/keys/{slave}/enc_keys", master)
        if code != 200:
            return report_denied(code, resp)
        key_id, k_master = resp["keys"][0]["key_ID"], base64.b64decode(resp["keys"][0]["key"])
        print(f"QKD key (emulated, ETSI 014) key_ID={key_id}")
    else:
        import oqs
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            pk = kem.generate_keypair()
            code, resp = call("POST", f"{kms}/hybrid/{slave}/enc_keys", master, {"mlkem_pk": base64.b64encode(pk).decode()})
            if code != 200:
                return report_denied(code, resp)
            k_pqc = kem.decap_secret(base64.b64decode(resp["mlkem_ct"]))
        k_qkd = base64.b64decode(resp["k_qkd"])
        key_id = resp["key_ID"]
        k_master = hkdf_sha256(k_qkd + k_pqc, resp["c_geo"].encode())
        print(f"key_ID   {key_id}")
        print(f"K_QKD    {fp(k_qkd)}...   (emulated QKD link)")
        print(f"K_PQC    {fp(k_pqc)}...   (ML-KEM-768, ct {len(base64.b64decode(resp['mlkem_ct']))} B)")
        print(f"C_geo    {resp['c_geo']}")
    print(f"K_session fingerprint at {master}: {fp(k_master)}")

    nonce = os.urandom(12)
    ct = AESGCM(k_master).encrypt(nonce, message.encode(), key_id.encode())
    print(f"encrypted {len(message)} B -> {base64.b64encode(ct).decode()[:48]}...")

    code, resp = call("GET", f"{kms}/api/v1/keys/{master}/dec_keys?key_ID={key_id}", slave)
    if code != 200:
        return report_denied(code, resp, who=slave)
    k_slave = base64.b64decode(resp["keys"][0]["key"])
    plain_text = AESGCM(k_slave).decrypt(nonce, ct, key_id.encode()).decode()
    print(f"K_session fingerprint at {slave}: {fp(k_slave)}  {'MATCH' if k_slave == k_master else 'MISMATCH'}")
    print(f"decrypted at {slave}: \"{plain_text}\"")
    print("RESULT: ACCESS GRANTED")
    return True


def report_denied(code, resp, who="node"):
    detail = resp.get("detail", resp)
    decision = detail.get("decision", {}) if isinstance(detail, dict) else {}
    print(f"HTTP {code}: {detail.get('message', detail) if isinstance(detail, dict) else detail}")
    if decision:
        print(f"trust score {decision.get('score')}  components {decision.get('components')}")
        for r in decision.get("reasons", []):
            print(f"  - {r}")
    print(f"RESULT: ACCESS DENIED ({who})")
    return False


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--kms", default="http://localhost:8000")
    p.add_argument("--master", default="node-01")
    p.add_argument("--slave", default="dashboard")
    p.add_argument("--plain", action="store_true")
    p.add_argument("--loop", type=float, default=0, help="repeat every N seconds")
    p.add_argument("--message", default="GEO-QSEC: encrypted situation report from node-01")
    a = p.parse_args()
    while True:
        exchange(a.kms, a.master, a.slave, a.plain, a.message)
        if not a.loop:
            break
        time.sleep(a.loop)


if __name__ == "__main__":
    main()
