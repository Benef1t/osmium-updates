#!/usr/bin/env python3
"""Build and sign the Osmium self-hosted update feed.

One P-256 key signs every platform. The feed is a static site (GitHub Pages):

    windows/<arch>.json              {"ok": true, "data": <signed envelope>}
    windows/index/<sha256>.json      file list of one Windows release
    windows/blocks/<xx>/<sha256>     content-defined, brotli-compressed file blocks
    mac/latest.json                  {"ok": true, "data": <signed envelope>}
    android/latest.json              {"ok": true, "data": <signed envelope>} (APK)

Large archives (Windows fallback zip, macOS app zip) are GitHub release assets.
The Windows format matches src/Osmium.Update/ReleaseIndex.cs; the macOS format
matches mac/macos/Runner/SelfUpdater.swift.

Requires: cryptography (all commands); brotli and numpy (Windows packages).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

BLOCK_MIN = 64 * 1024
BLOCK_MAX = 1024 * 1024
BLOCK_MASK = 0x3FFFF
INVENTORY = "osmium-update-files.json"
METADATA = "osmium-update.json"
VALID_DAYS = 60
GEAR = [int.from_bytes(hashlib.sha256(bytes([v])).digest()[:4], "little") for v in range(256)]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def dumps(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# ---------------------------------------------------------------- signing

def load_key(path: str | None) -> ec.EllipticCurvePrivateKey:
    pem = os.environ.get("OSMIUM_UPDATE_SIGNING_KEY") if not path else Path(path).read_text()
    if not pem:
        sys.exit("Signing key missing: pass --key or set OSMIUM_UPDATE_SIGNING_KEY")
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        sys.exit("The signing key must be an EC P-256 private key")
    return key


def key_id(public: ec.EllipticCurvePublicKey) -> str:
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return sha256(der)


def sign(key: ec.EllipticCurvePrivateKey, payload: dict) -> dict:
    raw = dumps(payload)
    r, s = decode_dss_signature(key.sign(raw, ec.ECDSA(hashes.SHA256())))
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return {"keyId": key_id(key.public_key()), "payload": b64url(raw), "signature": b64url(signature)}


def verify(public: ec.EllipticCurvePublicKey, envelope: dict) -> dict:
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    raw = unb64url(envelope["payload"])
    sig = unb64url(envelope["signature"])
    if envelope["keyId"] != key_id(public) or len(sig) != 64:
        raise ValueError("key mismatch")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    public.verify(der, raw, ec.ECDSA(hashes.SHA256()))
    return json.loads(raw)


def stamp(payload: dict) -> dict:
    now = int(time.time())
    return {**payload, "issued": now, "expires": now + VALID_DAYS * 86400}


def publish(path: Path, envelope: dict) -> None:
    write_bytes(path, dumps({"ok": True, "data": envelope}))


# ---------------------------------------------------------------- chunking

def chunk_bounds(data: bytes) -> list[tuple[int, int]]:
    """Same boundaries as UpdateDownloadClient.SeedAsync (gear hash, 64 KiB-1 MiB)."""
    import numpy as np

    n = len(data)
    if n == 0:
        return []
    arr = np.frombuffer(data, dtype=np.uint8)
    gear = np.array(GEAR, dtype=np.uint64)[arr]
    # roll & mask after byte i only depends on the last 18 bytes (shift by one per byte).
    h = np.zeros(n, dtype=np.uint64)
    for k in range(min(18, n)):
        h[k:] += gear[: n - k] << np.uint64(k)
    hits = np.flatnonzero((h & np.uint64(BLOCK_MASK)) == 0)
    bounds = []
    start = 0
    while start < n:
        lo = start + BLOCK_MIN - 1  # first index whose chunk length reaches the minimum
        hi = min(start + BLOCK_MAX - 1, n - 1)
        end = hi
        if lo <= hi:
            j = np.searchsorted(hits, lo)
            if j < len(hits) and hits[j] <= hi:
                end = int(hits[j])
        bounds.append((start, end + 1))
        start = end + 1
    return bounds


def store_block(blocks_dir: Path, chunk: bytes) -> dict:
    import brotli

    digest = sha256(chunk)
    packed = brotli.compress(chunk, quality=9)
    if len(packed) < len(chunk):
        stored, codec = packed, "br"
    else:
        stored, codec = chunk, "raw"
    stored_hash = sha256(stored)
    path = blocks_dir / stored_hash[:2] / stored_hash
    if not path.exists():
        write_bytes(path, stored)
    return {"sha256": digest, "size": len(chunk), "storedSha256": stored_hash,
            "storedSize": len(stored), "codec": codec}


# ---------------------------------------------------------------- windows

VERSION4 = re.compile(r"^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){3}$")


def cmd_windows(args) -> None:
    key = load_key(args.key)
    app = Path(args.app_dir)
    feed = Path(args.feed_dir)
    base = args.base_url.rstrip("/") + "/"
    if not VERSION4.match(args.version):
        sys.exit("Windows version must have four parts")
    meta = json.loads((app / METADATA).read_text(encoding="utf-8"))
    if meta.get("version") != args.version or meta.get("arch") != args.arch:
        sys.exit(f"{METADATA} does not match --version/--arch")
    inventory = json.loads((app / INVENTORY).read_text(encoding="utf-8"))
    paths = sorted(set(inventory) | {INVENTORY, METADATA})
    for required in ("Osmium.exe", "Osmium.dll", INVENTORY):
        if required not in paths:
            sys.exit(f"Missing {required}")

    blocks_dir = feed / "windows" / "blocks"
    files = []
    archive = Path(args.archive_out)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel in paths:
            data = (app / rel).read_bytes()
            blocks = [store_block(blocks_dir, data[a:b]) for a, b in chunk_bounds(data)]
            files.append({"path": rel, "size": len(data), "sha256": sha256(data), "blocks": blocks})
            info = zipfile.ZipInfo(rel, date_time=(2020, 1, 1, 0, 0, 0))  # deterministic archive
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data, compresslevel=6)
    index = dumps({"format": 1, "files": files})
    index_hash = sha256(index)
    write_bytes(feed / "windows" / "index" / f"{index_hash}.json", index)
    archive_bytes = archive.read_bytes()

    payload = stamp({
        "format": 1,
        "product": "Osmium",
        "arch": args.arch,
        "version": args.version,
        "sequence": int(args.version.split(".")[3]) or 1,
        "build": args.build,
        "index": {"urls": [f"{base}windows/index/{index_hash}.json"], "sha256": index_hash, "size": len(index)},
        "archive": {"urls": [args.archive_url], "sha256": sha256(archive_bytes), "size": len(archive_bytes)},
        "blocks": [f"{base}windows/blocks/"],
        "notes": args.notes or "",
    })
    current = feed / "windows" / f"{args.arch}.json"
    if current.exists():
        os.replace(current, feed / "windows" / f"{args.arch}.previous.json")
    publish(current, sign(key, payload))
    print(f"windows/{args.arch}: {args.version} ({len(files)} files, archive {len(archive_bytes)} bytes)")


def cmd_prune(args) -> None:
    """Drop Windows blocks and indexes no longer used by the current or previous release."""
    feed = Path(args.feed_dir)
    win = feed / "windows"
    keep_index, keep_blocks = set(), set()
    for manifest in win.glob("*.json"):
        payload = json.loads(unb64url(json.loads(manifest.read_text())["data"]["payload"]))
        digest = payload["index"]["sha256"]
        index_path = win / "index" / f"{digest}.json"
        if not index_path.exists():
            continue
        keep_index.add(index_path.name)
        for f in json.loads(index_path.read_text())["files"]:
            keep_blocks.update(b["storedSha256"] for b in f["blocks"])
    removed = 0
    for p in (win / "index").glob("*.json"):
        if p.name not in keep_index:
            p.unlink(); removed += 1
    for p in (win / "blocks").glob("*/*"):
        if p.name not in keep_blocks:
            p.unlink(); removed += 1
    print(f"pruned {removed} files")


# ---------------------------------------------------------------- macOS

def publish_single_file(args, platform: str, folder: str, data: bytes) -> None:
    key = load_key(args.key)
    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", args.version) or args.build < 1:
        sys.exit(f"{platform} version must be x.y.z with a positive build number")
    payload = stamp({
        "format": 1,
        "product": "Osmium",
        "platform": platform,
        "version": args.version,
        "build": args.build,
        "commit": args.commit or "",
        "notes": args.notes or "",
        "archive": {"urls": [args.archive_url], "sha256": sha256(data), "size": len(data)},
    })
    publish(Path(args.feed_dir) / folder / "latest.json", sign(key, payload))
    print(f"{platform}: {args.version}+{args.build} ({len(data)} bytes)")


def cmd_mac(args) -> None:
    publish_single_file(args, "macos", "mac", Path(args.zip).read_bytes())


def cmd_android(args) -> None:
    publish_single_file(args, "android", "android", Path(args.apk).read_bytes())


# ---------------------------------------------------------------- maintenance

def cmd_resign(args) -> None:
    """Refresh issued/expires on every published manifest (Windows rejects expired ones)."""
    key = load_key(args.key)
    feed = Path(args.feed_dir)
    for manifest in [*feed.glob("windows/*.json"), *feed.glob("mac/latest.json"),
                     *feed.glob("android/latest.json")]:
        envelope = json.loads(manifest.read_text())["data"]
        payload = verify(key.public_key(), envelope)
        publish(manifest, sign(key, stamp(payload)))
        print(f"re-signed {manifest.relative_to(feed)}")


def cmd_keygen(args) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    out = Path(args.private_out)
    out.write_bytes(private)
    os.chmod(out, 0o600)
    sys.stdout.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode())


def cmd_verify(args) -> None:
    public = serialization.load_pem_public_key(Path(args.public_key).read_bytes())
    envelope = json.loads(Path(args.manifest).read_text())["data"]
    print(json.dumps(verify(public, envelope), indent=2, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(required=True)

    p = sub.add_parser("keygen"); p.add_argument("--private-out", required=True); p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("windows")
    p.add_argument("--app-dir", required=True)
    p.add_argument("--arch", required=True, choices=["x64", "arm64"])
    p.add_argument("--version", required=True)
    p.add_argument("--build", required=True)
    p.add_argument("--feed-dir", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--archive-url", required=True)
    p.add_argument("--archive-out", required=True)
    p.add_argument("--notes")
    p.add_argument("--key")
    p.set_defaults(func=cmd_windows)

    p = sub.add_parser("mac")
    p.add_argument("--zip", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--build", required=True, type=int)
    p.add_argument("--commit")
    p.add_argument("--feed-dir", required=True)
    p.add_argument("--archive-url", required=True)
    p.add_argument("--notes")
    p.add_argument("--key")
    p.set_defaults(func=cmd_mac)

    p = sub.add_parser("android")
    p.add_argument("--apk", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--build", required=True, type=int)
    p.add_argument("--commit")
    p.add_argument("--feed-dir", required=True)
    p.add_argument("--archive-url", required=True)
    p.add_argument("--notes")
    p.add_argument("--key")
    p.set_defaults(func=cmd_android)

    p = sub.add_parser("prune"); p.add_argument("--feed-dir", required=True); p.set_defaults(func=cmd_prune)
    p = sub.add_parser("resign"); p.add_argument("--feed-dir", required=True); p.add_argument("--key"); p.set_defaults(func=cmd_resign)
    p = sub.add_parser("verify"); p.add_argument("--public-key", required=True); p.add_argument("--manifest", required=True)
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
