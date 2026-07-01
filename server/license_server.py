"""
LICENSE SERVER — runs centrally on the vendor's side (port 5000 locally)
=========================================================================
This is the one central server all clients' agents call out to.
Clients never run this themselves and never see private_key.pem.

Endpoints:
  POST /verify    — challenge-response + signed response (Guards 4 + 6)
  POST /telemetry — usage logging (metering)
  POST /revoke    — revoke a license
  GET  /usage     — recent usage events (machine-readable)
  GET  /admin     — admin dashboard (license list + anomaly flags)
  GET  /admin/license/<hash> — check-in history for one license
  GET  /health    — server health check
"""

import os
import sys
import json
import hashlib
import threading
from functools import wraps
from datetime import datetime, timezone
from flask import Flask, request, jsonify, render_template, redirect, url_for
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend

import db

app = Flask(__name__)
db.init_db()

# ── Load private key ─────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR    = os.path.join(BASE_DIR, "..", "keys")
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")

def load_private_key():
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

# ── Admin auth (lightweight — swap for real SSO before wider rollout) ────────
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "changeme-admin-token")

def require_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        token = request.headers.get("X-Admin-Token") or request.args.get("token")
        if token != ADMIN_TOKEN:
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)
    return wrapped

# ── Endpoint: POST /verify ────────────────────────────────────────────────────
@app.route("/verify", methods=["POST"])
def verify():
    """
    Guard 4 — Challenge-Response
    Guard 6 — Signed Server Response

    Binary sends: { nonce, cluster_id, license_hash }
    Server returns: { status, cluster_id, server_time, valid_until, signed_nonce } + signature
    """
    try:
        data       = request.get_json()
        nonce      = data.get("nonce", "")
        cluster_id = data.get("cluster_id", "")
        lic_hash   = data.get("license_hash", "")

        print(f"\n[SERVER] Verify request from cluster: {cluster_id[:16]}...")
        print(f"[SERVER] Nonce received: {nonce[:16]}...")

        # Check if license is revoked
        if db.is_revoked(lic_hash):
            print(f"[SERVER] ❌ License REVOKED")
            status = "denied"
            response_data = {
                "status":      "denied",
                "reason":      "license_revoked",
                "cluster_id":  cluster_id,
                "server_time": datetime.now(timezone.utc).isoformat(),
            }
        else:
            print(f"[SERVER] ✅ License approved")
            status = "approved"
            response_data = {
                "status":      "approved",
                "cluster_id":  cluster_id,
                "server_time": datetime.now(timezone.utc).isoformat(),
                "valid_until": "2027-12-31",
                "nonce_echo":  nonce,       # echo nonce back so binary can verify
            }

        # Persist the check-in and flag if this license suddenly moved clusters
        anomaly = db.record_checkin(lic_hash, cluster_id, request.remote_addr, status)
        if anomaly:
            print(f"[SERVER] ⚠️  ANOMALY — license {lic_hash[:16]}... checked in from a "
                  f"different cluster than last seen")

        # Sign the full response (Guard 6)
        private_key    = load_private_key()
        response_bytes = json.dumps(response_data, sort_keys=True).encode()
        signature      = private_key.sign(
            response_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print(f"[SERVER] ✅ Response signed with private key")

        return jsonify({
            "response":  response_data,
            "signature": signature.hex()
        })

    except Exception as e:
        print(f"[SERVER] ❌ Error: {e}")
        return jsonify({"error": str(e)}), 500


# ── Endpoint: POST /telemetry ─────────────────────────────────────────────────
@app.route("/telemetry", methods=["POST"])
def telemetry():
    """
    Usage metering — records every alert processed.
    In production: stored in database, shown in portal.
    """
    try:
        data        = request.get_json()
        cluster_id  = data.get("cluster_id", "")
        alert_type  = data.get("alert_type", "unknown")
        daily_count = data.get("daily_count", 0)

        db.record_telemetry(cluster_id, alert_type, daily_count)
        print(f"[SERVER] 📊 Telemetry: {alert_type} | daily_count={daily_count}")
        return jsonify({"received": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Endpoint: GET /usage ──────────────────────────────────────────────────────
@app.route("/usage", methods=["GET"])
def usage():
    """ Machine-readable view — recent usage events """
    events = db.get_usage_log(20)
    return jsonify({
        "total_events": len(events),
        "events": events
    })


# ── Endpoint: POST /revoke ────────────────────────────────────────────────────
@app.route("/revoke", methods=["POST"])
def revoke():
    """ Portal action — revoke a license """
    data = request.get_json()
    lic_hash = data.get("license_hash", "")
    db.revoke(lic_hash)
    print(f"[SERVER] 🚫 License revoked: {lic_hash[:16]}...")
    return jsonify({"revoked": True})


# ── Endpoint: GET /health ─────────────────────────────────────────────────────
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "server": "VelAI License Server"})


# ── Endpoint: GET /license-status/<hash> ──────────────────────────────────────
@app.route("/license-status/<license_hash>", methods=["GET"])
def license_status(license_hash):
    """
    Lightweight, frequently-pollable revocation check — deliberately separate
    from /verify (which does full cert pinning + nonce + signature, meant to
    run once/day). Agents poll this every ~60s so a revoke takes effect within
    that window instead of waiting for the next daily check-in.
    """
    return jsonify({"revoked": db.is_revoked(license_hash)})


# ── Admin portal — license visibility + anomaly detection ────────────────────
@app.route("/admin", methods=["GET"])
@require_admin
def admin_dashboard():
    search = request.args.get("q", "")
    status_filter = request.args.get("status", "")
    licenses = db.list_licenses(search=search, status_filter=status_filter)
    return render_template(
        "admin_dashboard.html",
        licenses=licenses,
        token=request.args.get("token", ""),
        q=search,
        status=status_filter,
    )


@app.route("/admin/license/<license_hash>", methods=["GET"])
@require_admin
def admin_license_detail(license_hash):
    lic = db.get_license(license_hash)
    checkins = db.get_checkins(license_hash)
    return render_template(
        "admin_license_detail.html",
        license=lic,
        license_hash=license_hash,
        checkins=checkins,
        token=request.args.get("token", ""),
    )


@app.route("/admin/revoke/<license_hash>", methods=["POST"])
@require_admin
def admin_revoke(license_hash):
    db.revoke(license_hash)
    print(f"[SERVER] 🚫 License revoked via admin portal: {license_hash[:16]}...")
    return redirect(url_for("admin_dashboard", token=request.args.get("token", "")))


@app.route("/admin/unrevoke/<license_hash>", methods=["POST"])
@require_admin
def admin_unrevoke(license_hash):
    db.unrevoke(license_hash)
    print(f"[SERVER] ✅ License restored via admin portal: {license_hash[:16]}...")
    return redirect(url_for("admin_dashboard", token=request.args.get("token", "")))


# ── Endpoint: POST /admin/register ────────────────────────────────────────────
@app.route("/admin/register", methods=["POST"])
@require_admin
def admin_register():
    """
    Called by keys/generate_keys.py right after issuing a license, so the
    dashboard knows the client name/tier/limits immediately instead of
    waiting for the agent's first daily check-in.
    """
    data = request.get_json()
    db.register_license(
        license_hash=data.get("license_hash", ""),
        client=data.get("client", ""),
        cluster_id=data.get("cluster_id", ""),
        tier=data.get("tier", ""),
        daily_limit=data.get("daily_limit", 0),
        monthly_limit=data.get("monthly_limit", 0),
    )
    print(f"[SERVER] 📋 License registered: {data.get('client')} ({data.get('tier')})")
    return jsonify({"registered": True})


# ── Main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 50)
    print("  VelAI License Server — central, vendor-side")
    print("=" * 50)

    if ADMIN_TOKEN == "changeme-admin-token":
        print("  ⚠️  ADMIN_TOKEN env var not set — using insecure default.")
        print("      Set ADMIN_TOKEN before exposing /admin beyond local testing.")

    # Use self-signed cert for local SSL (Guard 5 - cert pinning)
    cert_path = os.path.join(KEYS_DIR, "server_cert.pem")
    key_path  = os.path.join(KEYS_DIR, "private_key.pem")

    if os.path.exists(cert_path):
        print("  🔒 Running with SSL (self-signed cert)")
        print("  📌 Endpoints: /verify  /telemetry  /usage  /revoke  /license-status  /admin  /admin/register  /health")
        print("=" * 50)
        app.run(host="0.0.0.0", port=5000, ssl_context=(cert_path, key_path), debug=False)
    else:
        print("  ⚠️  No SSL cert found — run generate_keys.py first")
        print("  Running without SSL for now...")
        app.run(host="0.0.0.0", port=5000, debug=False)
