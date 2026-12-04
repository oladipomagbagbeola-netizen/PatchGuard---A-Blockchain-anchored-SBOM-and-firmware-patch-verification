#!/usr/bin/env python3
"""Creates deterministic demo artefacts: firmware images (genuine + tampered) and CycloneDX SBOMs.
Run:  python3 samples/generate_samples.py
"""
import hashlib, json, os, random

HERE = os.path.dirname(os.path.abspath(__file__))

def blob(seed: str, size: int = 4096) -> bytes:
    rnd = random.Random(seed)
    return bytes(rnd.getrandbits(8) for _ in range(size))

def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def sbom(product: str, version: str, comps):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "firmware", "name": product, "version": version}},
        "components": [
            {"type": "library", "name": n, "version": v,
             "hashes": [{"alg": "SHA-256", "content": sha256(blob(f"{n}-{v}", 512))}]}
            for n, v in comps
        ],
    }

def write(name: str, data: bytes):
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(data)

fw100 = blob("acme-router-1.0.0")
fw110 = blob("acme-router-1.1.0")
write("router_firmware_1.0.0.bin", fw100)
write("router_firmware_1.1.0.bin", fw110)
# SolarWinds-style tampering: same size, a few bytes changed + a "backdoor" marker
t = bytearray(fw100); t[1024:1040] = b"BACKDOOR-PAYLOAD"
write("router_firmware_1.0.0_TAMPERED.bin", bytes(t))

base = [("busybox", "1.36.1"), ("openssl", "3.0.13"), ("linux-kernel", "5.15.148"),
        ("zlib", "1.3.1"), ("mbedtls", "3.5.2")]
for ver, extra in (("1.0.0", [("log4j-core", "2.14.1")]), ("1.1.0", [])):
    doc = sbom("acme-router", ver, base + extra)
    write(f"router_sbom_{ver}.cdx.json", (json.dumps(doc, indent=2) + "\n").encode())

print("SHA-256 router_firmware_1.0.0.bin          ", sha256(fw100))
print("SHA-256 router_firmware_1.0.0_TAMPERED.bin ", sha256(bytes(t)))
