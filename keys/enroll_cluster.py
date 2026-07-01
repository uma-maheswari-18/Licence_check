"""
CLUSTER ENROLLMENT — safe to run inside (or hand to) a client's cluster
=========================================================================
This is the ONLY file in keys/ that may ever leave vendor infrastructure.
It contains no private key, no signing logic, and cannot issue or forge a
license — it only computes the cluster's licensing fingerprint and prints it.

Run this once, inside the target Kubernetes cluster, then send the printed
fingerprint back to the vendor. The vendor uses it with generate_keys.py
(CLIENT_FINGERPRINT_HASH=<value>) to issue a license bound to this cluster.

Set CLUSTER_UID_OVERRIDE to test this locally outside a real cluster.
"""

import os
import hashlib


def get_cluster_fingerprint() -> str:
    override = os.environ.get("CLUSTER_UID_OVERRIDE")
    if override:
        return hashlib.sha256(override.encode()).hexdigest(), "CLUSTER_UID_OVERRIDE env var"

    try:
        import requests
        sa_dir = "/var/run/secrets/kubernetes.io/serviceaccount"
        with open(os.path.join(sa_dir, "token")) as f:
            token = f.read().strip()
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        resp = requests.get(
            f"https://{host}:{port}/api/v1/namespaces/kube-system",
            headers={"Authorization": f"Bearer {token}"},
            verify=os.path.join(sa_dir, "ca.crt"),
            timeout=5,
        )
        resp.raise_for_status()
        cluster_uid = resp.json()["metadata"]["uid"]
        return hashlib.sha256(cluster_uid.encode()).hexdigest(), "in-cluster Kubernetes API"
    except Exception as e:
        raise SystemExit(
            f"Could not read the cluster UID ({e}).\n"
            f"Run this from inside the target Kubernetes cluster (e.g. as a one-off Job/pod),\n"
            f"or set CLUSTER_UID_OVERRIDE for local testing."
        )


if __name__ == "__main__":
    fingerprint, source = get_cluster_fingerprint()
    print("=" * 55)
    print("  VelAI — Cluster Enrollment")
    print("=" * 55)
    print(f"  Source      : {source}")
    print(f"  Fingerprint : {fingerprint}")
    print("=" * 55)
    print("  Send this fingerprint to your vendor to receive your license.")
    print("  This tool does not contain any private key and cannot issue licenses.")
