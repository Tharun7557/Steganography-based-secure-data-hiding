import base64
import io
import json
import os
import random
import struct
import zlib
from datetime import datetime
from typing import Tuple, List

from flask import Flask, jsonify, request, send_file, render_template
from PIL import Image
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2

# ---------------------------
# Config
# ---------------------------
app = Flask(__name__, static_folder="static", template_folder="templates")
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB uploads

# AEAD / Header
MAGIC = b"STG1"  # 4 bytes
VERSION = 1
FLAG_COMPRESSED = 0x01

# PBKDF2 rounds (security/perf tradeoff)
PBKDF2_ROUNDS = 200_000


# ---------------------------
# Helpers: KDF + AEAD (AES-GCM)
# ---------------------------
def kdf_from_passphrase(passphrase: str, salt: bytes, key_len: int = 32) -> bytes:
    return PBKDF2(passphrase, salt, dkLen=key_len, count=PBKDF2_ROUNDS, hmac_hash_module=SHA256)


def aead_encrypt(passphrase: str, plaintext: bytes, compress=True) -> bytes:
    """
    Produce: HEADER || (ciphertext || tag)
    Header layout:
      MAGIC(4) | VERSION(1) | FLAGS(1) | SALT_LEN(1) | NONCE_LEN(1) | PAYLOAD_LEN(4) | SALT | NONCE
    Where PAYLOAD = ct || tag (tag is 16 bytes for AES-GCM)
    """
    salt = os.urandom(16)
    key = kdf_from_passphrase(passphrase, salt)
    flags = 0

    data = plaintext
    if compress:
        comp = zlib.compress(plaintext, level=6)
        if len(comp) < len(plaintext):
            data = comp
            flags |= FLAG_COMPRESSED

    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(data)
    payload = ct + tag  # tag 16 bytes

    header = bytearray()
    header += MAGIC
    header += bytes([VERSION])
    header += bytes([flags])
    header += bytes([len(salt)])
    header += bytes([len(nonce)])
    header += struct.pack(">I", len(payload))
    header += salt
    header += nonce

    return bytes(header) + payload


def aead_decrypt(passphrase: str, blob: bytes) -> bytes:
    # Parse header
    if blob[:4] != MAGIC:
        raise ValueError("Not a supported stego payload")
    pos = 4
    version = blob[pos]; pos += 1
    if version != VERSION:
        raise ValueError("Unsupported version")
    flags = blob[pos]; pos += 1
    salt_len = blob[pos]; pos += 1
    nonce_len = blob[pos]; pos += 1
    payload_len = struct.unpack(">I", blob[pos:pos+4])[0]; pos += 4

    salt = blob[pos:pos+salt_len]; pos += salt_len
    nonce = blob[pos:pos+nonce_len]; pos += nonce_len
    payload = blob[pos:pos+payload_len]
    if len(payload) < 16:
        raise ValueError("Corrupted payload")

    key = kdf_from_passphrase(passphrase, salt)
    ct, tag = payload[:-16], payload[-16:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    data = cipher.decrypt_and_verify(ct, tag)
    if flags & FLAG_COMPRESSED:
        data = zlib.decompress(data)
    return data


# ---------------------------
# Helpers: bit/byte & permutation
# ---------------------------
def bytes_to_bitstring(b: bytes) -> List[int]:
    out = []
    for byte in b:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def bitstring_to_bytes(bits: List[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("bitstring length must be multiple of 8")
    out = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for j in range(8):
            v = (v << 1) | (bits[i + j] & 1)
        out.append(v)
    return bytes(out)


def image_to_bytes_rgb(img: Image.Image) -> Tuple[bytearray, int, int]:
    """Return flattened RGB bytes and width/height."""
    if img.mode != "RGB":
        img = img.convert("RGB")
    w, h = img.size
    return bytearray(img.tobytes()), w, h


def bytes_to_image_rgb(b: bytes, w: int, h: int) -> Image.Image:
    return Image.frombytes("RGB", (w, h), bytes(b))


def make_permutation_seed(passphrase: str) -> int:
    # Deterministic seed derived only from passphrase (so extraction can get the same order)
    digest = SHA256.new(passphrase.encode("utf-8")).digest()
    return int.from_bytes(digest, "big")


def permuted_indices(total_channels: int, seed: int) -> List[int]:
    rng = random.Random(seed)
    idx = list(range(total_channels))
    rng.shuffle(idx)
    return idx


def embed_bits_permuted(img: Image.Image, bits: List[int], passphrase: str) -> Image.Image:
    buf, w, h = image_to_bytes_rgb(img)
    total_channels = len(buf)  # 3 * w * h
    needed = len(bits)
    if needed > total_channels:
        raise ValueError("Message too large for cover image")

    seed = make_permutation_seed(passphrase)
    order = permuted_indices(total_channels, seed)

    # Write LSBs at permuted positions
    for i in range(needed):
        p = order[i]
        buf[p] = (buf[p] & 0xFE) | (bits[i] & 1)

    return bytes_to_image_rgb(buf, w, h)


def extract_bits_permuted(img: Image.Image, num_bits: int, passphrase: str) -> List[int]:
    buf, w, h = image_to_bytes_rgb(img)
    total_channels = len(buf)
    if num_bits > total_channels:
        raise ValueError("Not enough bits in cover")

    seed = make_permutation_seed(passphrase)
    order = permuted_indices(total_channels, seed)
    out = [0] * num_bits
    for i in range(num_bits):
        p = order[i]
        out[i] = buf[p] & 1
    return out


# ---------------------------
# Payload assembly helpers
# ---------------------------
def build_plaintext(message: str, up_file) -> bytes:
    """
    Build plaintext as either:
      - raw UTF-8 bytes (text only), or
      - JSON with message + file (base64) if a file is provided.
    """
    has_file = up_file and getattr(up_file, "filename", None) and up_file.filename != ""
    if not has_file:
        return message.encode("utf-8")

    fname = up_file.filename
    data = up_file.read()
    mime = up_file.mimetype or "application/octet-stream"
    obj = {
        "type": "bundle",
        "message": message,
        "file": {
            "name": fname,
            "mime": mime,
            "b64": base64.b64encode(data).decode("ascii"),
        },
        "ts": datetime.utcnow().isoformat() + "Z",
    }
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def parse_plaintext(b: bytes):
    """Return (mode, payload). mode is 'text' or 'bundle'."""
    try:
        obj = json.loads(b.decode("utf-8"))
        if isinstance(obj, dict) and obj.get("type") == "bundle":
            return "bundle", obj
    except Exception:
        pass
    # Fallback: plain text
    return "text", b.decode("utf-8", errors="replace")


# ---------------------------
# Routes
# ---------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.post("/capacity")
def capacity():
    image_file = request.files.get("image")
    if not image_file:
        return jsonify({"error": "Missing image"}), 400

    try:
        img = Image.open(image_file.stream)
        if img.mode != "RGB":
            img = img.convert("RGB")
        w, h = img.size
        bits = w * h * 3
        # Reserve 512 bits for overhead (length+headers)
        usable_bytes = max(0, (bits - 512) // 8)
        return jsonify({"width": w, "height": h, "bytes": usable_bytes})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.post("/embed")
def embed():
    image_file = request.files.get("image")
    message = request.form.get("message", "")
    password = request.form.get("password", "")
    up_file = request.files.get("payload")

    if not image_file or not password:
        return jsonify({"error": "Image and password are required"}), 400

    try:
        cover = Image.open(image_file.stream)
        # Build plaintext
        plaintext = build_plaintext(message, up_file)

        # AEAD blob (with header)
        blob = aead_encrypt(password, plaintext, compress=True)
        payload = struct.pack(">I", len(blob)) + blob  # total length prefix
        bits = bytes_to_bitstring(payload)

        stego = embed_bits_permuted(cover, bits, password)

        # Return clean PNG (no metadata)
        bio = io.BytesIO()
        stego.save(bio, format="PNG", optimize=True)
        bio.seek(0)
        filename = "stego.png"
        return send_file(
            bio,
            mimetype="image/png",
            as_attachment=True,
            download_name=filename,
        )
    except Exception as e:
        return jsonify({"error": f"Embed failed: {str(e)}"}), 400


@app.post("/extract")
def extract():
    """
    Returns JSON so the front-end can display the message in-page.
    No file download here.
    """
    image_file = request.files.get("image")
    password = request.form.get("password", "")

    if not image_file or not password:
        return jsonify({"error": "Image and password are required"}), 400

    try:
        img = Image.open(image_file.stream)

        # 1) Read 32-bit length prefix
        len_bits = extract_bits_permuted(img, 32, password)
        blob_len = struct.unpack(">I", bitstring_to_bytes(len_bits))[0]

        # 2) Read the rest (blob)
        all_bits = extract_bits_permuted(img, 32 + blob_len * 8, password)
        blob_bits = all_bits[32:]
        blob = bitstring_to_bytes(blob_bits)

        # 3) Decrypt
        plaintext = aead_decrypt(password, blob)

        mode, payload = parse_plaintext(plaintext)
        if mode == "text":
            return jsonify({"mode": "text", "message": payload})
        else:
            # bundle
            return jsonify({"mode": "bundle", **payload})
    except Exception as e:
        return jsonify({"error": f"Extract failed: {str(e)}"}), 400


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
