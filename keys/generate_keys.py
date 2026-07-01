"""
STEP 1 — Key Generation — VENDOR-ONLY, NEVER SHIP THIS FILE
==============================================================
Run this on YOUR machine only. It must never be sent to a client, alongside
private_key.pem. Clients only ever receive: the compiled agent, public_key.pem,
and their license.jwt.

Generates:
  - RSA private key  (never share this)
  - RSA public key   (goes inside the binary)
  - Self-signed SSL cert (for local certificate pinning test)
  - A signed license for the client's Kubernetes cluster fingerprint, supplied
    via CLIENT_FINGERPRINT_HASH (see keys/enroll_cluster.py) or, for local
    demo/testing only, CLUSTER_UID_OVERRIDE.
"""

import os
import hashlib
import uuid
import json
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID

KEYS_DIR = os.path.dirname(os.path.abspath(__file__))

# ── 1. Generate RSA keypair ──────────────────────────────────────────────────
def generate_rsa_keypair():
    print("\n[1/4] Generating RSA keypair...")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()

    # Save private key
    priv_path = os.path.join(KEYS_DIR, "private_key.pem")
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        ))

    # Save public key
    pub_path = os.path.join(KEYS_DIR, "public_key.pem")
    with open(pub_path, "wb") as f:
        f.write(public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    print(f"   ✅ Private key saved → {priv_path}")
    print(f"   ✅ Public key saved  → {pub_path}")
    print(f"   ⚠️  NEVER share private_key.pem — keep it on your server only")
    return private_key, public_key


# ── 2. Generate self-signed SSL certificate (for local cert pinning test) ───
def generate_ssl_cert(private_key):
    print("\n[2/4] Generating self-signed SSL certificate...")

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VelAI RCA License Server"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(private_key, hashes.SHA256())
    )

    cert_path = os.path.join(KEYS_DIR, "server_cert.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    # Calculate cert fingerprint (this gets hardcoded in the binary)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    fingerprint = hashlib.sha256(cert_der).hexdigest()

    fp_path = os.path.join(KEYS_DIR, "cert_fingerprint.txt")
    with open(fp_path, "w") as f:
        f.write(fingerprint)

    print(f"   ✅ SSL cert saved        → {cert_path}")
    print(f"   ✅ Cert fingerprint saved → {fp_path}")
    print(f"   📌 Fingerprint: {fingerprint[:32]}...")
    return fingerprint


# ── 3. Get the target client's cluster fingerprint ───────────────────────────
def get_cluster_fingerprint():
    """
    Derives the licensing fingerprint for the client's Kubernetes cluster.

    This script runs on the VENDOR's machine, which is never itself the
    client's cluster — so the fingerprint has to be supplied, not auto-detected
    here. Two supported sources:
      - CLIENT_FINGERPRINT_HASH — the real production path. The client ran
        keys/enroll_cluster.py once inside their own cluster and sent back the
        printed hash; pass that value through as-is (it's already hashed).
      - CLUSTER_UID_OVERRIDE — local demo/testing only. A raw fake cluster UID
        that gets hashed here, same as enroll_cluster.py would do for real.
    """
    print("\n[3/4] Reading target cluster fingerprint...")

    client_hash = os.environ.get("CLIENT_FINGERPRINT_HASH")
    override    = os.environ.get("CLUSTER_UID_OVERRIDE")

    if client_hash:
        fingerprint = client_hash
        cluster_uid = "n/a — pre-hashed value received from enroll_cluster.py"
        source      = "CLIENT_FINGERPRINT_HASH env var"
    elif override:
        cluster_uid = override
        fingerprint = hashlib.sha256(cluster_uid.encode()).hexdigest()
        source      = "CLUSTER_UID_OVERRIDE env var (local demo/testing only)"
    else:
        raise SystemExit(
            "No cluster fingerprint supplied.\n"
            "Have the client run keys/enroll_cluster.py inside their cluster and send you\n"
            "the printed fingerprint, then re-run this with CLIENT_FINGERPRINT_HASH=<value>.\n"
            "For local demo/testing only, set CLUSTER_UID_OVERRIDE instead."
        )

    fp_path = os.path.join(KEYS_DIR, "cluster_fingerprint.txt")
    with open(fp_path, "w") as f:
        f.write(fingerprint)

    info_path = os.path.join(KEYS_DIR, "cluster_info.json")
    with open(info_path, "w") as f:
        json.dump({
            "cluster_uid": cluster_uid,
            "source": source,
            "fingerprint": fingerprint
        }, f, indent=2)

    print(f"   Source      : {source}")
    print(f"   ✅ Fingerprint: {fingerprint[:32]}...")
    print(f"   ✅ Saved → {fp_path}")
    return fingerprint


# ── 4. Issue a signed license JWT ────────────────────────────────────────────
def issue_license(private_key, cluster_fingerprint, client_name="DemoClient",
                  days_valid=30, daily_limit=300, monthly_limit=9000, tier="professional"):
    print(f"\n[4/4] Issuing license for {client_name}...")

    import jwt as pyjwt

    payload = {
        "cluster_id":           cluster_fingerprint,
        "client":               client_name,
        "tier":                 tier,
        "daily_alert_limit":    daily_limit,
        "monthly_alert_limit":  monthly_limit,
        "iat":                  datetime.now(timezone.utc),
        "exp":                  datetime.now(timezone.utc) + timedelta(days=days_valid),
        "iss":                  "VelAI-LicenseServer",
    }

    private_key_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )

    token = pyjwt.encode(payload, private_key_pem, algorithm="RS256")

    license_path = os.path.join(KEYS_DIR, "..", "licenses", "license.jwt")
    os.makedirs(os.path.dirname(license_path), exist_ok=True)
    with open(license_path, "w") as f:
        f.write(token)

    print(f"   Client       : {client_name}")
    print(f"   Tier         : {tier}")
    print(f"   Daily limit  : {daily_limit} alerts")
    print(f"   Monthly limit: {monthly_limit} alerts")
    print(f"   Valid for    : {days_valid} days")
    print(f"   Expires      : {(datetime.now(timezone.utc) + timedelta(days=days_valid)).strftime('%Y-%m-%d')}")
    print(f"   ✅ License saved → licenses/license.jwt")

    _register_with_dashboard(token, client_name, cluster_fingerprint, tier, daily_limit, monthly_limit)
    return token


def _register_with_dashboard(token, client_name, cluster_fingerprint, tier, daily_limit, monthly_limit):
    """
    Best-effort: tells the central license server's admin dashboard about this
    license at issuance time, so client/tier/limits show up immediately instead
    of staying blank until the agent's first daily check-in. Never fails the
    overall key-generation run if the server isn't reachable from here.
    """
    server_url  = os.environ.get("LICENSE_SERVER_URL", "https://127.0.0.1:5000")
    admin_token = os.environ.get("ADMIN_TOKEN")
    if not admin_token:
        print("   ⚠️  ADMIN_TOKEN not set — skipping dashboard registration "
              "(client/tier will appear once the agent first checks in)")
        return

    try:
        import requests
        license_hash = hashlib.sha256(token.encode()).hexdigest()
        resp = requests.post(
            f"{server_url}/admin/register",
            json={
                "license_hash":  license_hash,
                "client":        client_name,
                "cluster_id":    cluster_fingerprint,
                "tier":          tier,
                "daily_limit":   daily_limit,
                "monthly_limit": monthly_limit,
            },
            headers={"X-Admin-Token": admin_token},
            verify=False,
            timeout=5,
        )
        if resp.status_code == 200:
            print(f"   ✅ Registered with admin dashboard → {server_url}/admin")
        else:
            print(f"   ⚠️  Dashboard registration returned {resp.status_code} — "
                  f"client/tier will appear once the agent first checks in")
    except Exception as e:
        print(f"   ⚠️  Could not reach dashboard to register ({e}) — "
              f"client/tier will appear once the agent first checks in")


# ── Main ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 55)
    print("  VelAI RCA Agent — Key & License Generator")
    print("  Run this ONCE on your server")
    print("=" * 55)

    private_key, public_key = generate_rsa_keypair()
    cert_fingerprint        = generate_ssl_cert(private_key)
    cluster_fp               = get_cluster_fingerprint()
    token                   = issue_license(private_key, cluster_fp)

    print("\n" + "=" * 55)
    print("  ✅ All keys and license generated successfully!")
    print("  Next step: run  python server/license_server.py")
    print("=" * 55)
