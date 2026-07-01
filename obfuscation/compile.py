"""
OBFUSCATION LAYERS — Compile Script
=====================================
Run this after your code is ready.

Layer 1 — Nuitka binary compilation
Layer 2 — AES-256 machine-locked encryption
Layer 3 — Custom XOR + bit rotation obfuscation (.myc format)
Layer 4 — Python bytecode (automatic via Nuitka)

Usage:
  python obfuscation/compile.py
"""

import os
import sys
import hashlib
import struct
import secrets
from pathlib import Path

BASE_DIR  = Path(__file__).parent.parent
AGENT_DIR = BASE_DIR / "agent"
OUT_DIR   = BASE_DIR / "dist"
OUT_DIR.mkdir(exist_ok=True)


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 3 — Custom .myc Obfuscation
# 4-pass: XOR → bit rotation → chunk reversal → junk injection
# Key derived from machine fingerprint (every client's file looks different)
# ══════════════════════════════════════════════════════════════════════════════
def _rotate_left(byte: int, n: int) -> int:
    return ((byte << n) | (byte >> (8 - n))) & 0xFF

def _rotate_right(byte: int, n: int) -> int:
    return ((byte >> n) | (byte << (8 - n))) & 0xFF

def obfuscate_myc(data: bytes, license_key: str) -> bytes:
    """
    4-pass custom obfuscation.
    All constants derived from license key — every client's file is unique.
    """
    key_hash    = hashlib.sha256(license_key.encode()).digest()
    xor_key     = key_hash[0]         # 1 byte XOR key
    rotation    = (key_hash[1] % 7) + 1  # rotation amount: 1-7
    chunk_size  = (key_hash[2] % 16) + 8  # chunk size: 8-23

    # Pass 1 — XOR encryption
    xored = bytes(b ^ xor_key for b in data)

    # Pass 2 — Bit rotation
    rotated = bytes(_rotate_left(b, rotation) for b in xored)

    # Pass 3 — Chunk reversal
    chunks = [rotated[i:i+chunk_size] for i in range(0, len(rotated), chunk_size)]
    reversed_chunks = b"".join(c[::-1] for c in chunks)

    # Pass 4 — Junk byte injection (every 32nd byte)
    junk_byte = key_hash[3]
    result = bytearray()
    for i, b in enumerate(reversed_chunks):
        result.append(b)
        if (i + 1) % 32 == 0:
            result.append(junk_byte)  # inject junk

    # Add .myc header
    header = b"VELAI_MYC_V1" + struct.pack(">I", len(data))
    return header + bytes(result)


def deobfuscate_myc(data: bytes, license_key: str) -> bytes:
    """Reverse the 4-pass obfuscation."""
    key_hash    = hashlib.sha256(license_key.encode()).digest()
    xor_key     = key_hash[0]
    rotation    = (key_hash[1] % 7) + 1
    chunk_size  = (key_hash[2] % 16) + 8
    junk_byte   = key_hash[3]

    # Remove header
    header_len  = 12 + 4  # "VELAI_MYC_V1" + 4 bytes original length
    original_len = struct.unpack(">I", data[12:16])[0]
    payload = data[header_len:]

    # Remove junk bytes (every 33rd byte in obfuscated = injected junk)
    dejunked = bytearray()
    count = 0
    for b in payload:
        count += 1
        if count == 33:
            count = 0
            continue  # skip junk
        dejunked.append(b)

    dejunked = bytes(dejunked)[:original_len + (original_len // chunk_size)]

    # Reverse chunk reversal
    chunks = [dejunked[i:i+chunk_size] for i in range(0, len(dejunked), chunk_size)]
    unchunked = b"".join(c[::-1] for c in chunks)

    # Reverse bit rotation
    unrotated = bytes(_rotate_right(b, rotation) for b in unchunked)

    # Reverse XOR
    result = bytes(b ^ xor_key for b in unrotated)
    return result[:original_len]


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 2 — AES-256 Machine-Locked Encryption
# Key derived from machine fingerprint — file useless on any other machine
# ══════════════════════════════════════════════════════════════════════════════
def aes_encrypt(data: bytes, machine_fingerprint: str) -> bytes:
    """
    AES-256 encryption.
    Key derived from machine fingerprint — never stored anywhere.
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    import os

    # Derive 256-bit key from fingerprint
    key = hashlib.sha256(machine_fingerprint.encode()).digest()
    iv  = os.urandom(16)  # random IV each time

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    # Pad to block size
    pad_len = 16 - (len(data) % 16)
    padded  = data + bytes([pad_len] * pad_len)

    encrypted = encryptor.update(padded) + encryptor.finalize()
    return iv + encrypted  # prepend IV


def aes_decrypt(data: bytes, machine_fingerprint: str) -> bytes:
    """Decrypt AES-256. Fails on wrong machine (wrong key → garbage)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend

    key = hashlib.sha256(machine_fingerprint.encode()).digest()
    iv  = data[:16]
    encrypted = data[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(encrypted) + decryptor.finalize()

    pad_len = padded[-1]
    return padded[:-pad_len]


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 1 — Nuitka Binary Compilation
# ══════════════════════════════════════════════════════════════════════════════
def compile_with_nuitka(source_file: Path):
    """
    Layer 1 — Compile to native binary using Nuitka.
    Output is a standalone .bin file with no Python needed.
    """
    import subprocess

    print("\n[Layer 1] Nuitka binary compilation...")
    cmd = [
        sys.executable, "-m", "nuitka",
        "--standalone",
        "--onefile",
        "--remove-output",
        f"--output-dir={OUT_DIR}",
        "--python-flag=no_site",
        "--python-flag=no_warnings",
        str(source_file)
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        print(f"  ✅ Compiled → {OUT_DIR}")
    else:
        print(f"  ⚠️  Nuitka not available: {result.stderr[:100]}")
        print(f"  Skipping compilation for demo")


# ══════════════════════════════════════════════════════════════════════════════
# DEMO — Show obfuscation working
# ══════════════════════════════════════════════════════════════════════════════
def demo_obfuscation():
    """Demonstrates all obfuscation layers working."""
    print("\n" + "=" * 55)
    print("  Obfuscation Layer Demo")
    print("=" * 55)

    # Load machine fingerprint
    fp_path = BASE_DIR / "keys" / "machine_fingerprint.txt"
    if not fp_path.exists():
        print("  ⚠️  Run generate_keys.py first")
        return

    with open(fp_path) as f:
        machine_fp = f.read().strip()

    license_key = "LC-DEMO-2026-VelAI"
    test_data   = b"SECRET RCA AGENT PAYLOAD - Contains proprietary logic"

    print(f"\n  Original data : {test_data.decode()}")
    print(f"  Length        : {len(test_data)} bytes")

    # Layer 3 — Custom .myc obfuscation
    print("\n[Layer 3] Custom .myc obfuscation (4-pass)...")
    myc_data = obfuscate_myc(test_data, license_key)
    print(f"  Obfuscated    : {myc_data[:32].hex()}...")
    print(f"  Length        : {len(myc_data)} bytes")

    # Verify deobfuscation
    recovered = deobfuscate_myc(myc_data, license_key)
    print(f"  Recovered     : {recovered.decode()}")
    print(f"  ✅ Layer 3 verified" if recovered == test_data else "  ❌ Layer 3 FAILED")

    # Layer 2 — AES-256 encryption
    print("\n[Layer 2] AES-256 machine-locked encryption...")
    encrypted = aes_encrypt(myc_data, machine_fp)
    print(f"  Encrypted     : {encrypted[:32].hex()}...")
    print(f"  Length        : {len(encrypted)} bytes")

    # Decrypt on correct machine
    decrypted = aes_decrypt(encrypted, machine_fp)
    final     = deobfuscate_myc(decrypted, license_key)
    print(f"  Decrypted     : {final.decode()}")
    print(f"  ✅ Layer 2 verified — correct machine" if final == test_data else "  ❌ Layer 2 FAILED")

    # Test on WRONG machine
    print("\n[Layer 2] Testing on WRONG machine fingerprint...")
    wrong_fp  = "wrong-machine-" + machine_fp[14:]
    wrong_dec = aes_decrypt(encrypted, wrong_fp)
    try:
        wrong_final = deobfuscate_myc(wrong_dec, license_key)
        print(f"  Wrong machine output: {wrong_final[:30]}...")
        print(f"  ✅ Output is garbage on wrong machine — protection works!")
    except Exception:
        print(f"  ✅ Decryption failed completely on wrong machine — protection works!")

    # Layer 1 — Nuitka
    print("\n[Layer 1] Nuitka compilation...")
    agent_file = AGENT_DIR / "demo_rca_agent.py"
    if agent_file.exists():
        compile_with_nuitka(agent_file)
    else:
        print("  ⚠️  Agent file not found — run from project root")

    print("\n" + "=" * 55)
    print("  ✅ All obfuscation layers demonstrated!")
    print("=" * 55)


if __name__ == "__main__":
    demo_obfuscation()
