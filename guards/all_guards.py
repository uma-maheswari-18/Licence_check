"""
LICENSE GUARDS — All 8 in one file
====================================
Guard 1  — Cluster Fingerprint
Guard 2  — RSA Signed License (JWT verify)
Guard 3  — JWT Expiry Token
Guard 4  — Challenge-Response Nonce
Guard 5  — Certificate Pinning
Guard 6  — Signed Server Response
Guard 7  — Scattered Hidden Checkpoints
Guard 8  — Poison Pill Math
"""

import os
import sys
import uuid
import json
import hashlib
import time
import threading
from datetime import datetime, timezone
from pathlib import Path

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE_DIR    = Path(__file__).parent.parent
KEYS_DIR    = BASE_DIR / "keys"
LICENSE_DIR = BASE_DIR / "licenses"
CACHE_DIR   = BASE_DIR / "licenses"

PUBLIC_KEY_PATH      = KEYS_DIR / "public_key.pem"
LICENSE_PATH         = LICENSE_DIR / "license.jwt"
CERT_FINGERPRINT_PATH= KEYS_DIR / "cert_fingerprint.txt"
DAILY_TOKEN_PATH     = CACHE_DIR / "daily_token.json"

SERVER_URL = os.environ.get("LICENSE_SERVER_URL", "https://127.0.0.1:5000")

# ── Shared license state ──────────────────────────────────────────────────────
_license_state = {
    "valid":           False,
    "cluster_id":      None,
    "tier":            "none",
    "daily_limit":     0,
    "monthly_limit":   0,
    "daily_count":     0,
    "monthly_count":   0,
    "last_reset_date": None,
    "k_constant":      0.0,   # Guard 8 poison pill constant
}
_state_lock = threading.Lock()


# ══════════════════════════════════════════════════════════════════════════════
# GUARD 1 — Cluster Fingerprint
# ══════════════════════════════════════════════════════════════════════════════
SERVICEACCOUNT_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


def _get_cluster_fingerprint() -> str:
    """
    Read the cluster's kube-system namespace UID and return its SHA-256 hash.

    Pods are ephemeral and get rescheduled across nodes, so hardware (CPU/disk/MAC)
    is not a stable identity inside Kubernetes. The kube-system namespace UID is
    fixed for the lifetime of the cluster, so it's used as the licensing unit instead.

    CLUSTER_UID_OVERRIDE lets this run outside a real cluster (local dev/demo/tests).
    """
    override = os.environ.get("CLUSTER_UID_OVERRIDE")
    if override:
        return hashlib.sha256(override.encode()).hexdigest()

    try:
        with open(SERVICEACCOUNT_DIR / "token", "r") as f:
            token = f.read().strip()

        host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")

        import requests
        resp = requests.get(
            f"https://{host}:{port}/api/v1/namespaces/kube-system",
            headers={"Authorization": f"Bearer {token}"},
            verify=str(SERVICEACCOUNT_DIR / "ca.crt"),
            timeout=5,
        )
        resp.raise_for_status()
        cluster_uid = resp.json()["metadata"]["uid"]
        return hashlib.sha256(cluster_uid.encode()).hexdigest()

    except Exception:
        return "cluster-fingerprint-error"


def guard1_cluster_check(expected_cluster_id: str) -> bool:
    """
    Guard 1 — Cluster Fingerprint
    Compares current cluster fingerprint to the one in the license.
    """
    current_fp = _get_cluster_fingerprint()
    result = (current_fp == expected_cluster_id)
    if result:
        print("  [Guard 1] ✅ Cluster fingerprint matches")
    else:
        print("  [Guard 1] ❌ Cluster mismatch — wrong cluster!")
        print(f"            Expected : {expected_cluster_id[:24]}...")
        print(f"            Got      : {current_fp[:24]}...")
    return result


# ══════════════════════════════════════════════════════════════════════════════
# GUARD 2 + 3 — RSA Signed License + JWT Expiry
# ══════════════════════════════════════════════════════════════════════════════
def guard2_and_3_verify_jwt() -> dict | None:
    """
    Guard 2 — Verifies RSA signature on the JWT
    Guard 3 — Verifies expiry date inside the JWT
    Both happen in one jwt.decode() call — no server needed.
    Returns payload dict if valid, None if invalid.
    """
    try:
        import jwt as pyjwt
        from cryptography.hazmat.primitives import serialization

        # Read license file
        if not LICENSE_PATH.exists():
            print("  [Guard 2] ❌ License file not found!")
            return None

        with open(LICENSE_PATH, "r") as f:
            token = f.read().strip()

        # Read public key (hardcoded in real binary — read from file here for demo)
        if not PUBLIC_KEY_PATH.exists():
            print("  [Guard 2] ❌ Public key not found!")
            return None

        with open(PUBLIC_KEY_PATH, "rb") as f:
            public_key_pem = f.read()

        # Decode — this AUTOMATICALLY checks:
        #   ✅ RSA signature (Guard 2)
        #   ✅ Expiry date   (Guard 3)
        payload = pyjwt.decode(
            token,
            public_key_pem,
            algorithms=["RS256"],
            options={"verify_exp": True}
        )

        print("  [Guard 2] ✅ RSA signature valid — license is genuine")
        print(f"  [Guard 3] ✅ License not expired — valid until {payload.get('exp')}")
        print(f"            Client : {payload.get('client')}")
        print(f"            Tier   : {payload.get('tier')}")
        print(f"            Daily limit  : {payload.get('daily_alert_limit')}")
        print(f"            Monthly limit: {payload.get('monthly_alert_limit')}")
        return payload

    except Exception as e:
        name = type(e).__name__
        if "Expired" in name:
            print("  [Guard 3] ❌ License EXPIRED — contact vendor to renew")
        elif "Invalid" in name or "Decode" in name:
            print("  [Guard 2] ❌ License signature INVALID — tampered or fake!")
        else:
            print(f"  [Guard 2/3] ❌ JWT error: {e}")
        return None


# ══════════════════════════════════════════════════════════════════════════════
# GUARD 4 + 5 + 6 — Daily Server Call
# (Challenge-Response + Certificate Pinning + Signed Server Response)
# ══════════════════════════════════════════════════════════════════════════════
def guard_4_5_6_daily_server_call(cluster_id: str, license_token: str) -> bool:
    """
    Guard 5 — Certificate Pinning (checks cert before sending anything)
    Guard 4 — Challenge-Response  (sends nonce, server signs it back)
    Guard 6 — Signed Server Response (verifies server's full signed reply)

    All happen in ONE HTTPS connection.
    Returns True if server approves, False otherwise.
    """
    try:
        import requests
        import ssl
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.backends import default_backend
        from cryptography import x509

        # ── Guard 5: Certificate Pinning ──────────────────────────────────────
        # Load the expected cert fingerprint (hardcoded in real binary)
        if not CERT_FINGERPRINT_PATH.exists():
            print("  [Guard 5] ⚠️  No cert fingerprint file — skipping pinning (add in production)")
            pinning_ok = True
        else:
            with open(CERT_FINGERPRINT_PATH, "r") as f:
                expected_fp = f.read().strip()

            # Get the actual server cert fingerprint — connect to the same
            # host/port the daily call itself uses (SERVER_URL), not a
            # hardcoded localhost. Central server lives off-box now.
            import socket
            from urllib.parse import urlparse
            parsed = urlparse(SERVER_URL)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 443

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # local test — we pin manually
            with socket.create_connection((host, port), timeout=3) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as s:
                    cert_der = s.getpeercert(binary_form=True)
            actual_fp = hashlib.sha256(cert_der).hexdigest()

            if actual_fp == expected_fp:
                print("  [Guard 5] ✅ Certificate pinning passed — real server confirmed")
                pinning_ok = True
            else:
                print("  [Guard 5] ❌ Certificate mismatch — possible fake server or MITM!")
                print(f"            Expected: {expected_fp[:32]}...")
                print(f"            Got     : {actual_fp[:32]}...")
                return False

        # ── Guard 4: Challenge-Response ───────────────────────────────────────
        nonce        = str(uuid.uuid4())
        license_hash = hashlib.sha256(license_token.encode()).hexdigest()

        print(f"  [Guard 4] Sending nonce: {nonce[:16]}...")

        # Send to server (skip SSL verify for self-signed local cert)
        # Short timeout: the central license server being slow must never
        # stall the agent — fall through to the grace-period token instead.
        resp = requests.post(
            f"{SERVER_URL}/verify",
            json={
                "nonce":        nonce,
                "cluster_id":   cluster_id,
                "license_hash": license_hash,
            },
            verify=False,   # local self-signed cert — in production: verify=True
            timeout=3
        )

        if resp.status_code != 200:
            print(f"  [Guard 4] ❌ Server returned {resp.status_code}")
            return False

        result = resp.json()
        response_data = result.get("response", {})
        signature_hex = result.get("signature", "")

        # ── Guard 6: Verify signed server response ────────────────────────────
        with open(PUBLIC_KEY_PATH, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())

        response_bytes = json.dumps(response_data, sort_keys=True).encode()
        signature      = bytes.fromhex(signature_hex)

        public_key.verify(
            signature,
            response_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("  [Guard 6] ✅ Server response signature verified — genuine server")

        # Check nonce echo (Guard 4 final check)
        if response_data.get("nonce_echo") != nonce:
            print("  [Guard 4] ❌ Nonce mismatch — possible replay attack!")
            return False
        print("  [Guard 4] ✅ Nonce verified — no replay attack")

        # Check approval
        if response_data.get("status") != "approved":
            print(f"  [Guard 6] ❌ Server denied: {response_data.get('reason')}")
            return False

        print("  [Guard 6] ✅ Server approved — daily token stored")

        # Store daily token locally
        daily_token = {
            "approved":    True,
            "server_time": response_data.get("server_time"),
            "valid_until": response_data.get("valid_until"),
            "cluster_id":  cluster_id,
            "nonce":       nonce,
            "signature":   signature_hex,
            "stored_at":   datetime.now(timezone.utc).isoformat(),
        }
        with open(DAILY_TOKEN_PATH, "w") as f:
            json.dump(daily_token, f, indent=2)

        return True

    except requests.exceptions.Timeout:
        print(f"  [Guards 4/5/6] ⚠️  Central license server slow/not responding within timeout")
        return _check_grace_period()

    except requests.exceptions.ConnectionError:
        print(f"  [Guards 4/5/6] ⚠️  Central license server unreachable (connection failed)")
        return _check_grace_period()

    except Exception as e:
        print(f"  [Guards 4/5/6] ⚠️  Server error: {e}")
        return _check_grace_period()


def _check_grace_period() -> bool:
    """
    If server is unreachable — check if we have a recent daily token (grace period).
    Allow up to 3 days offline.
    """
    GRACE_DAYS = 3
    if not DAILY_TOKEN_PATH.exists():
        print("  [Grace] ❌ No daily token and server unreachable — HARD STOP")
        return False

    with open(DAILY_TOKEN_PATH, "r") as f:
        token = json.load(f)

    stored_at = datetime.fromisoformat(token.get("stored_at", "2000-01-01T00:00:00+00:00"))
    age_days  = (datetime.now(timezone.utc) - stored_at).days

    if age_days <= GRACE_DAYS:
        print(f"  [Grace] ⚠️  Server unreachable — using {age_days}d old token ({GRACE_DAYS - age_days}d grace remaining)")
        return True
    else:
        print(f"  [Grace] ❌ Grace period expired ({age_days}d old) — HARD STOP")
        return False


# ══════════════════════════════════════════════════════════════════════════════
# GUARD 7 — Scattered Hidden Checkpoints
# ══════════════════════════════════════════════════════════════════════════════
class _LicenseCore:
    """
    Internal class — provides license factors used by unrelated modules.
    Each module calls get_factor(key) — looks like a config/calibration call.
    If license invalid → returns corrupting value instead of 1.0.
    """
    _valid    = False
    _factors  = {}

    @classmethod
    def _init(cls, valid: bool):
        cls._valid = valid
        if valid:
            # All factors = 1.0 → no effect on calculations
            cls._factors = {
                "log":        1.0,
                "confidence": 1.0,
                "report":     1.0,
                "ingestion":  1.0,
                "alert":      1.0,
                "triage":     1.0,
                "fusion":     1.0,
                "planner":    1.0,
                "output":     1.0,
            }
        else:
            # All factors corrupt silently — no crash
            cls._factors = {
                "log":        0.0,
                "confidence": 0.73,
                "report":     0.0,
                "ingestion":  0.61,
                "alert":      0.44,
                "triage":     0.88,
                "fusion":     0.52,
                "planner":    0.69,
                "output":     0.0,
            }

    @classmethod
    def get_factor(cls, key: str) -> float:
        """Called from unrelated modules — looks like a calibration constant."""
        return cls._factors.get(key, 1.0 if cls._valid else 0.5)


def guard7_init_checkpoints(valid: bool):
    """Initialize all scattered checkpoint factors."""
    _LicenseCore._init(valid)
    if valid:
        print("  [Guard 7] ✅ Hidden checkpoints armed — all factors nominal")
    else:
        print("  [Guard 7] ⚠️  License invalid — silent corruption active")


def get_license_factor(key: str) -> float:
    """
    Called from anywhere in the codebase.
    Looks like a calibration/config call — not a license check.
    """
    return _LicenseCore.get_factor(key)


# ══════════════════════════════════════════════════════════════════════════════
# GUARD 8 — Poison Pill Math
# ══════════════════════════════════════════════════════════════════════════════
def guard8_compute_k_constant(cluster_fingerprint: str) -> float:
    """
    Guard 8 — Poison Pill Math
    Derives a float constant K from the cluster fingerprint.

    Correct cluster  → K = 1.0  (math works perfectly)
    Wrong cluster    → K = 0.85-0.99 (subtly wrong — no crash)

    K is baked into every confidence score calculation silently.
    """
    # Load expected fingerprint (hardcoded in real binary — read from file for demo)
    cluster_fp_path = KEYS_DIR / "cluster_fingerprint.txt"
    if not cluster_fp_path.exists():
        return 0.91  # no reference — assume wrong cluster

    with open(cluster_fp_path, "r") as f:
        expected_fp = f.read().strip()

    expected_hash = hashlib.sha256(expected_fp.encode()).hexdigest()
    actual_hash   = hashlib.sha256(cluster_fingerprint.encode()).hexdigest()

    if actual_hash == expected_hash:
        print("  [Guard 8] ✅ Cluster fingerprint verified — K = 1.0 (math correct)")
        return 1.0
    else:
        # Derive a plausible-but-wrong constant from the wrong fingerprint
        val = int(actual_hash[:8], 16) / 0xFFFFFFFF
        k   = 0.85 + (val * 0.12)   # gives something like 0.87-0.97
        print(f"  [Guard 8] ⚠️  Wrong cluster — K = {k:.4f} (confidence scores will be wrong)")
        return k


# ══════════════════════════════════════════════════════════════════════════════
# ENTITLEMENT RULES — Daily / Monthly Limits
# ══════════════════════════════════════════════════════════════════════════════
def check_alert_limit() -> bool:
    """
    Check if daily and monthly alert limits allow processing this alert.
    Returns True if allowed, False if limit exceeded or the license has been
    revoked remotely (see _revocation_poll_loop) since startup.
    """
    with _state_lock:
        if not _license_state["valid"]:
            print("  [Limits] ⛔ License no longer valid — cannot process")
            return False

        today = datetime.now(timezone.utc).date().isoformat()

        # Reset daily counter at midnight
        if _license_state["last_reset_date"] != today:
            _license_state["daily_count"]     = 0
            _license_state["last_reset_date"] = today
            print(f"  [Limits] 🔄 Daily counter reset for {today}")

        daily_count   = _license_state["daily_count"]
        monthly_count = _license_state["monthly_count"]
        daily_limit   = _license_state["daily_limit"]
        monthly_limit = _license_state["monthly_limit"]

        if daily_limit > 0 and daily_count >= daily_limit:
            print(f"  [Limits] ❌ Daily alert limit reached ({daily_count}/{daily_limit})")
            return False

        if monthly_limit > 0 and monthly_count >= monthly_limit:
            print(f"  [Limits] ❌ Monthly alert limit reached ({monthly_count}/{monthly_limit})")
            return False

        # Increment counters
        _license_state["daily_count"]   += 1
        _license_state["monthly_count"] += 1
        return True


def is_license_valid() -> bool:
    """True until the revocation watcher (or a failed startup check) flips this off."""
    with _state_lock:
        return _license_state["valid"]


def get_usage_stats() -> dict:
    """Returns current usage stats — for logging and telemetry."""
    with _state_lock:
        return {
            "daily_count":    _license_state["daily_count"],
            "monthly_count":  _license_state["monthly_count"],
            "daily_limit":    _license_state["daily_limit"],
            "monthly_limit":  _license_state["monthly_limit"],
        }


# ══════════════════════════════════════════════════════════════════════════════
# MASTER LICENSE CHECK — runs all 8 guards in order
# ══════════════════════════════════════════════════════════════════════════════
def run_all_guards(skip_server: bool = False) -> bool:
    """
    Runs all 8 guards in sequence.
    Call this at agent startup.

    skip_server=True  → skips Guards 4/5/6 (for offline/air-gap testing)
    skip_server=False → full check including daily server call
    """
    print("\n" + "=" * 55)
    print("  VelAI RCA Agent — License Check Starting")
    print("=" * 55)

    # ── Guards 2 + 3: Verify JWT (signature + expiry) ─────────────────────
    print("\n[STARTUP CHECKS — local, no server needed]")
    payload = guard2_and_3_verify_jwt()
    if payload is None:
        print("\n❌ LICENSE CHECK FAILED — agent will not start\n")
        return False

    cluster_id    = payload.get("cluster_id", "")
    daily_limit   = payload.get("daily_alert_limit", 0)
    monthly_limit = payload.get("monthly_alert_limit", 0)
    tier          = payload.get("tier", "none")

    # ── Guard 1: Cluster Fingerprint ───────────────────────────────────────
    if not guard1_cluster_check(cluster_id):
        print("\n❌ LICENSE CHECK FAILED — wrong cluster\n")
        return False

    # ── Guard 8: Compute K constant ───────────────────────────────────────
    current_fp = _get_cluster_fingerprint()
    k_constant = guard8_compute_k_constant(current_fp)

    with open(LICENSE_PATH, "r") as f:
        license_token = f.read().strip()

    # ── Guards 4 + 5 + 6: Daily server call ───────────────────────────────
    if not skip_server:
        print("\n[DAILY SERVER CALL — one HTTPS connection]")

        server_ok = guard_4_5_6_daily_server_call(cluster_id, license_token)
        if not server_ok:
            print("\n❌ LICENSE CHECK FAILED — server denied or grace period expired\n")
            return False
    else:
        print("\n[DAILY SERVER CALL — skipped (offline/air-gap mode)]")
        print("  [Guards 4/5/6] ⚠️  Running on JWT expiry only (air-gap mode)")

    # ── Guard 7: Initialize scattered checkpoints ─────────────────────────
    print("\n[RUNTIME GUARDS — active throughout execution]")
    guard7_init_checkpoints(valid=True)

    # ── Store in shared state ─────────────────────────────────────────────
    with _state_lock:
        _license_state["valid"]         = True
        _license_state["cluster_id"]    = cluster_id
        _license_state["tier"]          = tier
        _license_state["daily_limit"]   = daily_limit
        _license_state["monthly_limit"] = monthly_limit
        _license_state["k_constant"]    = k_constant
        _license_state["last_reset_date"] = datetime.now(timezone.utc).date().isoformat()

    # ── Start background watchers — keep running for the life of the process ─
    license_hash = hashlib.sha256(license_token.encode()).hexdigest()
    start_revocation_watcher(license_hash)
    if not skip_server:
        start_daily_recheck(cluster_id, license_token)

    print("\n" + "=" * 55)
    print("  ✅ ALL LICENSE CHECKS PASSED — Agent is cleared")
    print(f"  Tier: {tier} | Daily limit: {daily_limit} | Monthly: {monthly_limit}")
    print("=" * 55 + "\n")
    return True


def get_k_constant() -> float:
    """Returns the K constant for Guard 8 — called from confidence scorer."""
    return _license_state.get("k_constant", 1.0)


# ══════════════════════════════════════════════════════════════════════════════
# BACKGROUND WATCHERS — run for the life of the process, not just at startup
# ══════════════════════════════════════════════════════════════════════════════
def _revocation_poll_loop(license_hash: str):
    """
    Lightweight, frequent check: "has anyone revoked me?" — deliberately
    separate from the heavy daily call (cert pinning + nonce + signature),
    which only needs to run once/day. This is how a revoke takes effect
    within ~REVOCATION_POLL_SECONDS instead of waiting for the next daily
    check-in or the 3-day grace window to expire.
    """
    interval = int(os.environ.get("REVOCATION_POLL_SECONDS", "60"))
    while True:
        time.sleep(interval)
        with _state_lock:
            if not _license_state["valid"]:
                return  # already stopped — nothing left to watch for
        try:
            import requests
            resp = requests.get(
                f"{SERVER_URL}/license-status/{license_hash}",
                verify=False, timeout=3,
            )
            if resp.status_code == 200 and resp.json().get("revoked"):
                with _state_lock:
                    _license_state["valid"] = False
                print("\n  [Watcher] 🚫 License revoked remotely — halting further processing\n")
                return
        except Exception:
            # Best-effort only — server being unreachable here never affects
            # the grace-period logic, it just means we try again next cycle.
            continue


def _daily_recheck_loop(cluster_id: str, license_token: str):
    """Re-runs the heavy daily call (Guards 4/5/6) on a timer for a long-running agent."""
    interval = int(os.environ.get("DAILY_RECHECK_SECONDS", str(24 * 60 * 60)))
    while True:
        time.sleep(interval)
        with _state_lock:
            if not _license_state["valid"]:
                return
        guard_4_5_6_daily_server_call(cluster_id, license_token)


def start_revocation_watcher(license_hash: str):
    interval = os.environ.get("REVOCATION_POLL_SECONDS", "60")
    threading.Thread(target=_revocation_poll_loop, args=(license_hash,), daemon=True).start()
    print(f"  [Watcher] 🔁 Revocation poll started (every {interval}s)")


def start_daily_recheck(cluster_id: str, license_token: str):
    threading.Thread(target=_daily_recheck_loop, args=(cluster_id, license_token), daemon=True).start()
