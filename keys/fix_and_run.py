"""
FIX SCRIPT — Run this ONCE on your machine
==========================================
This regenerates keys, cert, fingerprint and license
all matched to YOUR cluster. Then run the agent again.
Set CLUSTER_UID_OVERRIDE to test against a specific cluster UID
when not running inside a real Kubernetes cluster.
"""

import os, sys, hashlib, json
from pathlib import Path
from datetime import datetime, timezone, timedelta

BASE_DIR = Path(__file__).parent.parent
KEYS_DIR = Path(__file__).parent

print("=" * 55)
print("  VelAI — Fix & Regenerate All Keys")
print("  Run this ONCE on your machine")
print("=" * 55)

# ── Step 1: Generate fresh RSA keypair ──────────────────
print("\n[1/5] Generating fresh RSA keypair...")
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key  = private_key.public_key()

with open(KEYS_DIR / "private_key.pem", "wb") as f:
    f.write(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

with open(KEYS_DIR / "public_key.pem", "wb") as f:
    f.write(public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))

print("   ✅ RSA keypair generated")

# ── Step 2: Generate fresh SSL cert ─────────────────────
print("\n[2/5] Generating fresh SSL certificate...")
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "VelAI RCA License Server"),
    x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
])
cert = (x509.CertificateBuilder()
    .subject_name(subject).issuer_name(issuer)
    .public_key(private_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.now(timezone.utc))
    .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
    .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
    .sign(private_key, hashes.SHA256()))

with open(KEYS_DIR / "server_cert.pem", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

# Save cert fingerprint — this is what gets hardcoded in binary
cert_der    = cert.public_bytes(serialization.Encoding.DER)
fingerprint = hashlib.sha256(cert_der).hexdigest()
with open(KEYS_DIR / "cert_fingerprint.txt", "w") as f:
    f.write(fingerprint)

print(f"   ✅ SSL cert generated")
print(f"   📌 Cert fingerprint: {fingerprint[:32]}...")

# ── Step 3: Read the target cluster's fingerprint ───────
print("\n[3/5] Reading target cluster fingerprint...")

cluster_uid = os.environ.get("CLUSTER_UID_OVERRIDE")
source = "CLUSTER_UID_OVERRIDE env var"

if not cluster_uid:
    try:
        import requests
        sa_dir = "/var/run/secrets/kubernetes.io/serviceaccount"
        with open(os.path.join(sa_dir, "token")) as f:
            token = f.read().strip()
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        r = requests.get(
            f"https://{host}:{port}/api/v1/namespaces/kube-system",
            headers={"Authorization": f"Bearer {token}"},
            verify=os.path.join(sa_dir, "ca.crt"),
            timeout=5,
        )
        r.raise_for_status()
        cluster_uid = r.json()["metadata"]["uid"]
        source = "in-cluster Kubernetes API"
    except Exception:
        cluster_uid = "cluster-uid-unknown"
        source = "none — set CLUSTER_UID_OVERRIDE"

cluster_fp = hashlib.sha256(cluster_uid.encode()).hexdigest()

with open(KEYS_DIR / "cluster_fingerprint.txt", "w") as f:
    f.write(cluster_fp)

with open(KEYS_DIR / "cluster_info.json", "w") as f:
    json.dump({"cluster_uid": cluster_uid, "source": source,
               "fingerprint": cluster_fp}, f, indent=2)

print(f"   Cluster UID : {cluster_uid}")
print(f"   Source      : {source}")
print(f"   ✅ Cluster fingerprint: {cluster_fp[:32]}...")

# ── Step 4: Issue fresh license JWT ─────────────────────
print("\n[4/5] Issuing fresh license JWT for THIS cluster...")
import jwt as pyjwt

payload = {
    "cluster_id":           cluster_fp,
    "client":               "DemoClient",
    "tier":                 "professional",
    "daily_alert_limit":    300,
    "monthly_alert_limit":  9000,
    "iat":                  datetime.now(timezone.utc),
    "exp":                  datetime.now(timezone.utc) + timedelta(days=30),
    "iss":                  "VelAI-LicenseServer",
}
priv_pem = private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption())

token = pyjwt.encode(payload, priv_pem, algorithm="RS256")

license_path = BASE_DIR / "licenses" / "license.jwt"
license_path.parent.mkdir(exist_ok=True)
with open(license_path, "w") as f:
    f.write(token)

print(f"   ✅ License JWT issued")
print(f"   Tier         : professional")
print(f"   Daily limit  : 300 alerts")
print(f"   Monthly limit: 9000 alerts")
print(f"   Expires      : {(datetime.now(timezone.utc)+timedelta(days=30)).strftime('%Y-%m-%d')}")

# ── Step 5: Clean up any old daily token ────────────────
print("\n[5/5] Cleaning up old daily token...")
old_token = BASE_DIR / "licenses" / "daily_token.json"
if old_token.exists():
    old_token.unlink()
    print("   ✅ Old daily token removed")
else:
    print("   ✅ No old token to remove")

print("\n" + "=" * 55)
print("  ✅ All keys regenerated for YOUR cluster!")
print()
print("  Now run in TWO terminals:")
print()
print("  Terminal 1:")
print("    python server/license_server.py")
print()
print("  Terminal 2:")
print("    python agent/demo_rca_agent.py")
print("=" * 55 + "\n")
