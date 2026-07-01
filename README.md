# VelAI RCA Agent — License Demo

## Project Structure
```
demo_rca_agent/
├── keys/
│   ├── generate_keys.py      ← VENDOR-ONLY, never ships — issues licenses
│   ├── enroll_cluster.py     ← CLIENT-SAFE — only computes a fingerprint
│   ├── fix_and_run.py        ← alternative all-in-one regenerate script (local dev only)
│   ├── private_key.pem       ← generated — NEVER share
│   ├── public_key.pem        ← generated — goes in binary
│   ├── server_cert.pem       ← self-signed SSL cert
│   ├── cert_fingerprint.txt  ← for Guard 5 pinning
│   └── cluster_fingerprint.txt
├── licenses/
│   └── license.jwt           ← generated signed license
├── server/
│   ├── license_server.py     ← STEP 2 — run in terminal 1 (central server)
│   ├── db.py                 ← SQLite persistence for admin portal
│   └── templates/            ← admin dashboard HTML
├── guards/
│   └── all_guards.py         ← all 8 guards
├── agent/
│   └── demo_rca_agent.py     ← STEP 3 — run in terminal 2
├── obfuscation/
│   └── compile.py            ← STEP 4 — obfuscation demo
└── deploy/
    ├── license-server/       ← Dockerfile + k8s manifests for the central server
    └── agent/rbac.yaml       ← RBAC so the agent can read the cluster UID
```

## How to Run (local demo)

Licensing is now bound to a **Kubernetes cluster UID**, not hardware. Since
this is running outside a real cluster, set `CLUSTER_UID_OVERRIDE` to a fake
UID — it stands in for the client's actual `kube-system` namespace UID, which
is what would be read automatically when running inside a real cluster.

Pick one fake UID and one admin token and use them consistently across all
steps below (e.g. `demo-cluster-001` / `changeme`). The server must be started
**before** generating keys, since key generation registers the new license
with the running dashboard.

### Terminal 1 — Start the central license server
```bash
cd demo_rca_agent
source .venv/bin/activate

ADMIN_TOKEN="changeme" python server/license_server.py
```

### Terminal 2 — Generate keys + license, then run the agent
```bash
cd demo_rca_agent
source .venv/bin/activate

# Step 1 — generate keys + license for this "cluster" and register it
ADMIN_TOKEN="changeme" CLUSTER_UID_OVERRIDE="demo-cluster-001" python keys/generate_keys.py

# Step 2 — run the agent (all 8 guards active) — same UID as Step 1
CLUSTER_UID_OVERRIDE="demo-cluster-001" python agent/demo_rca_agent.py
```

### Optional — view the admin portal
```
https://127.0.0.1:5000/admin?token=changeme
```
Shows every license, its last-seen cluster ID, and flags it as "moved
clusters" if the same license ever checks in from a different `cluster_id`.
Each license row links to its full check-in history and has a Revoke button.

### Optional — obfuscation demo
```bash
python obfuscation/compile.py
```

## Onboarding a real client (not local demo)

`generate_keys.py` requires `private_key.pem` and must **never** ship to a
client — if it did, they could self-sign their own license, since Guard 2 only
checks "was this signed by the matching private key," and they'd have it.
Only `keys/enroll_cluster.py` (no private key, no signing code, cannot issue
or forge anything) is safe to run inside a client's cluster.

1. Client runs `keys/enroll_cluster.py` once inside their own Kubernetes
   cluster (e.g. as a one-off Job) and sends back the printed fingerprint.
2. Vendor issues the license using that value:
   ```bash
   ADMIN_TOKEN="changeme" CLIENT_FINGERPRINT_HASH="<value from step 1>" python keys/generate_keys.py
   ```
3. Vendor ships the client only: the compiled agent, `public_key.pem`, and
   the generated `license.jwt`. `private_key.pem` and `generate_keys.py`
   never leave vendor infrastructure.

(`CLUSTER_UID_OVERRIDE` — used throughout the local demo above — remains a
shortcut for testing only; it skips the enrollment step by hashing a fake UID
directly, which is fine on your own machine but isn't how a real client gets
licensed.)

## Revocation speed & check-in cadence

Two separate background checks run for the life of the agent process, not
just at startup:
- **Daily recheck** (`DAILY_RECHECK_SECONDS`, default 24h) — re-runs the full
  Guards 4/5/6 call (cert pinning + nonce + signature). This is the expensive
  one, so it stays infrequent.
- **Revocation poll** (`REVOCATION_POLL_SECONDS`, default 60s) — a cheap
  `GET /license-status/<hash>` check, nothing else. If it ever sees
  `revoked: true`, the agent stops processing new alerts immediately, without
  waiting for the next daily check or for the 3-day grace period to expire.

To actually see this happen: run the agent with `CONTINUOUS_MODE=1` (instead
of exiting after 5 alerts, it keeps processing one every 5 seconds), then
revoke the license from `/admin` while it's running — within ~60 seconds the
agent prints `💀 License revoked remotely — agent shutting down` and stops on
its own.
```bash
CONTINUOUS_MODE=1 CLUSTER_UID_OVERRIDE="demo-cluster-001" python agent/demo_rca_agent.py
```

## Testing checklist

After running the steps above, confirm:
- [ ] Agent output ends with `✅ ALL LICENSE CHECKS PASSED` and processes 5 demo alerts.
- [ ] `/admin?token=changeme` shows the license with **Client = DemoClient**, **Plan =
      professional**, **Status = active**, and **RCAs (MTD) = 5/9000** (not blank/"-").
- [ ] Search box (`?q=Demo`) and the status dropdown filter the table correctly.
- [ ] Click the license hash → detail page shows the Customer Information panel
      (tier, status, quota %, daily/monthly limits, first/last seen) above the check-in history.
- [ ] Click **Revoke** → status badge flips to `revoked`, and re-running the agent now fails
      Guard 2/3 with a denied check-in (confirms revocation actually blocks the agent).
- [ ] Stop the server (`Ctrl+C` in Terminal 1) and re-run the agent — it should still pass via
      the grace-period token (look for `[Grace] ... using 0d old token`), proving a down/slow
      central server doesn't block the agent.
- [ ] Run the agent with `CONTINUOUS_MODE=1`, then revoke the license from `/admin` while it's
      running — confirm it stops itself within ~60s without needing a restart.
- [ ] `keys/enroll_cluster.py` (with `CLUSTER_UID_OVERRIDE` set) runs standalone and prints a
      fingerprint without touching `private_key.pem` or any other file under `keys/`.

## Important: regenerating keys while the server is running

`generate_keys.py` / `fix_and_run.py` create a **new SSL cert** every time
they run. The license server only loads `server_cert.pem` once at startup,
so if you regenerate keys, **restart the server** afterward — otherwise
Guard 5 (certificate pinning) will report a mismatch (this is expected
behavior, not a bug).

## What You Will See
- Guard 1: Cluster fingerprint check (kube-system UID, or `CLUSTER_UID_OVERRIDE` locally)
- Guard 2: RSA signature verification
- Guard 3: JWT expiry check
- Guards 4+5+6: Daily server call (cert pinning + nonce + signed response)
- Guard 7: Scattered checkpoints initialized
- Guard 8: K constant computed
- 5 demo alerts processed with limits tracked
- Obfuscation layers 2+3 demonstrated

## License Entitlement Rules (in license.jwt)
- daily_alert_limit: 300
- monthly_alert_limit: 9000
- tier: professional
- expires: 30 days from generation

## Deploying for real (not local demo)
- `deploy/license-server/` — Dockerfile + k8s Deployment/Service/PVC to run
  the license server centrally, on your own infrastructure. Private key is
  mounted from a k8s Secret, never baked into the image.
- `deploy/agent/rbac.yaml` — apply this in the **client's** cluster alongside
  the agent so its pod can read the `kube-system` namespace UID.
- Set `LICENSE_SERVER_URL` on the agent's side to point at your real central
  server instead of `https://127.0.0.1:5000`.
