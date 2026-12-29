#!/usr/bin/env python3
"""Print the APK Signing Block certificate SHA-256 digests of a signed APK.

Fallback verifier for CI when apksigner is unavailable. Implements the
APK Signature Scheme v2/v3 container layout (pair sequence around the
'APK Sig Block 42' magic) and DER-walks the SignerInfo for X.509 certs.
"""
import hashlib
import struct
import sys

MAGIC = b"APK Sig Block 42"
V2_ID = 0x7109871A
V3_ID = 0xF05368C0
V3_ROTATION_ID = 0x1F94DC4C


def load_block(data: bytes) -> dict[int, bytes]:
    end = data.rfind(MAGIC)
    if end == -1:
        raise SystemExit("ERROR: no APK Signing Block found (unsigned apk?)")
    block_size = struct.unpack("<Q", data[end - 8 : end])[0]
    start = end + len(MAGIC) - block_size - 8
    block = data[start : end - 8]  # leading size + pairs
    pairs: dict[int, bytes] = {}
    pos = 8
    while pos < len(block):
        (plen,) = struct.unpack("<Q", block[pos : pos + 8])
        chunk = block[pos + 8 : pos + 8 + plen]
        (pid,) = struct.unpack("<I", chunk[:4])
        pairs[pid] = chunk[4:]
        pos += 8 + plen
    return pairs


def der_length(buf: bytes, idx: int) -> tuple[int, int]:
    """Return (header_len, content_len) for DER tag at idx."""
    b = buf[idx + 1]
    if b < 0x80:
        return 2, b
    n = b & 0x7F
    return 2 + n, int.from_bytes(buf[idx + 2 : idx + 2 + n], "big")


def find_certs(der: bytes) -> list[bytes]:
    """Brute-walk a DER blob collecting Certificate SEQUENCEs (TBSCert at offset 0 of a cert is SEQUENCE)."""
    certs = []
    i = 0
    n = len(der)
    while i < n - 4:
        if der[i] == 0x30:  # SEQUENCE
            try:
                hdr, clen = der_length(der, i)
            except Exception:
                i += 1
                continue
            total = hdr + clen
            blob = der[i : i + total]
            # Cheap heuristic: X.509 v3 certs embed OID 2.5.29.x extensions and rsa/ed25519 OIDs.
            if b"\x06\x03U\x1d" in blob and total > 300:
                certs.append(blob)
                i += total
                continue
        i += 1
    return certs


def main() -> None:
    apk = sys.argv[1]
    with open(apk, "rb") as f:
        data = f.read()
    pairs = load_block(data)
    schemes = {k: v for k, v in pairs.items() if k in (V2_ID, V3_ID, V3_ROTATION_ID)}
    if not schemes:
        raise SystemExit(f"ERROR: no v2/v3 signature pairs; ids={[hex(k) for k in pairs]}")
    seen = set()
    for pid, blob in sorted(schemes.items()):
        # blob = len + Sequence(sig) + len + SignerInfo sequence — collect certs from the whole blob
        for cert in find_certs(blob):
            fp = hashlib.sha256(cert).hexdigest()
            digest = ":".join(fp[i : i + 2].upper() for i in range(0, 64, 2))
            if digest in seen:
                continue
            seen.add(digest)
            print(f"scheme={pid:#010x} cert SHA-256: {digest}")
    expected = "75:1D:5F:9A:36:9E:BA:5C:95:1D:FB:41:CD:3F:93:44:93:ED:1C:4E:2C:0C:68:6A:83:6E:4A:CA:C9:78:06:CB"
    if expected in seen:
        print("OK: release keystore fingerprint matches backup README")
    else:
        raise SystemExit(f"ERROR: expected release fingerprint {expected}, got {sorted(seen)}")


if __name__ == "__main__":
    main()
