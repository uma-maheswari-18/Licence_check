"""
DEMO RCA AGENT — Full Demo with All 8 Guards + Obfuscation Layers
==================================================================
This is the main agent file.

Obfuscation layers applied:
  Layer 1 — Nuitka compilation (run: python obfuscation/compile.py)
  Layer 2 — AES-256 machine-locked encryption (in obfuscation/encrypt.py)
  Layer 3 — Custom .myc obfuscation (in obfuscation/obfuscate.py)
  Layer 4 — Python bytecode
  Layer 5 — License enforcement (Guards 1-8 below)
  Layer 6 — Integrity self-hash check
  Layer 7 — Anti-debug detection

Guards woven in:
  Guard 1  — cluster check      (startup)
  Guard 2  — RSA signature      (startup)
  Guard 3  — JWT expiry         (startup)
  Guard 4  — challenge-response (daily)
  Guard 5  — cert pinning       (daily)
  Guard 6  — signed response    (daily)
  Guard 7  — scattered factors  (every alert)
  Guard 8  — K constant in math (every RCA calc)
"""

import os
import sys
import time
import hashlib
import threading
import requests
import json
from datetime import datetime, timezone
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from guards.all_guards import (
    run_all_guards,
    check_alert_limit,
    get_usage_stats,
    get_license_factor,   # Guard 7 — scattered checkpoints
    get_k_constant,        # Guard 8 — poison pill
    is_license_valid,      # revocation watcher status
)

BASE_DIR   = Path(__file__).parent.parent
SERVER_URL = os.environ.get("LICENSE_SERVER_URL", "https://127.0.0.1:5000")

# ══════════════════════════════════════════════════════════════════════════════
# OBFUSCATION LAYER — Integrity Self-Hash Check (Layer 6)
# ══════════════════════════════════════════════════════════════════════════════
def _integrity_check():
    """
    Layer 6 — Self-hash check.
    Binary checks its own SHA-256 at startup.
    In production: compare against value stored in signed license token.
    Here: just compute and display for demo.
    """
    this_file = Path(__file__)
    with open(this_file, "rb") as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()
    print(f"[Integrity] File hash: {file_hash[:32]}... ✅")
    return file_hash


# ══════════════════════════════════════════════════════════════════════════════
# OBFUSCATION LAYER — Anti-Debug Detection (Layer 7)
# ══════════════════════════════════════════════════════════════════════════════
def _anti_debug_check():
    """
    Layer 7 — Anti-debug detection.
    Checks for common debugger/spy tools.
    In production: runs before anything else loads.
    """
    debugger_names = ["gdb", "ghidra", "ida", "x64dbg", "radare2", "strace", "ltrace"]

    try:
        import subprocess
        result = subprocess.run(
            ["ps", "aux"],
            capture_output=True, text=True, timeout=3
        )
        processes = result.stdout.lower()

        for dbg in debugger_names:
            if dbg in processes:
                print(f"[Anti-Debug] ❌ Debugger detected: {dbg} — shutting down")
                sys.exit(1)

        # Also check TracerPid in /proc/self/status
        try:
            with open("/proc/self/status", "r") as f:
                for line in f:
                    if "TracerPid" in line:
                        tracer_pid = int(line.split(":")[1].strip())
                        if tracer_pid != 0:
                            print(f"[Anti-Debug] ❌ Tracer detected (PID {tracer_pid}) — shutting down")
                            sys.exit(1)
        except Exception:
            pass

        print("[Anti-Debug] ✅ No debuggers detected")

    except Exception:
        pass


# ══════════════════════════════════════════════════════════════════════════════
# DEMO RCA ENGINE
# These modules simulate your real rca_graph.py, fusion_engine.py etc.
# Guard 7 factors and Guard 8 K constant are woven in silently.
# ══════════════════════════════════════════════════════════════════════════════

def _log_writer(message: str):
    """
    Simulates log_writer.py
    Guard 7 checkpoint hidden here — looks like log config.
    """
    # Hidden checkpoint — looks like a log level multiplier
    _log_factor = get_license_factor("log")           # Guard 7
    if _log_factor == 0:
        return  # Silent corruption — logs suppressed
    timestamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"  [{timestamp}] {message}")


def _triage_alert(alert: dict) -> dict:
    """
    Simulates triage.py
    Guard 7 checkpoint hidden here — looks like triage calibration.
    """
    _triage_cal = get_license_factor("triage")        # Guard 7

    severity_map = {"cpu_high": 0.9, "memory_high": 0.8, "disk_full": 0.85, "network_spike": 0.7}
    base_severity = severity_map.get(alert.get("type", ""), 0.5)

    return {
        **alert,
        "severity": base_severity * _triage_cal,      # Guard 7 woven in
        "triaged_at": datetime.now(timezone.utc).isoformat()
    }


def _collect_evidence(alert: dict) -> list:
    """
    Simulates ai_engine.py evidence collection.
    Guard 7 checkpoint hidden here — looks like evidence weight config.
    """
    _evidence_weight = get_license_factor("ingestion")  # Guard 7

    evidence = [
        {"source": "metrics",    "finding": f"CPU spike to {alert.get('value', 95)}%", "weight": 0.9 * _evidence_weight},
        {"source": "logs",       "finding": "Memory leak in service XYZ",               "weight": 0.8 * _evidence_weight},
        {"source": "traces",     "finding": "Thread pool exhaustion detected",           "weight": 0.7 * _evidence_weight},
    ]
    return evidence


def _calculate_confidence(evidence: list, alert_type: str) -> float:
    """
    Simulates fusion_engine.py confidence calculation.

    Guard 7 — confidence factor woven in
    Guard 8 — K constant (poison pill) woven in

    On correct machine  : K = 1.0 → correct confidence
    On wrong machine    : K = 0.87-0.97 → silently wrong confidence
    """
    # Guard 7 — hidden checkpoint inside scorer
    _conf_factor = get_license_factor("confidence")    # Guard 7

    # Guard 8 — poison pill constant
    K = get_k_constant()                               # Guard 8

    if not evidence:
        return 0.0

    raw_score = sum(e.get("weight", 0) for e in evidence) / len(evidence)

    # Apply both guards — looks like normal math
    final_confidence = raw_score * _conf_factor * K

    return round(min(final_confidence, 1.0), 4)


def _generate_report(alert: dict, evidence: list, confidence: float) -> dict:
    """
    Simulates report generation.
    Guard 7 checkpoint hidden here — looks like report format flag.
    """
    _report_flag = get_license_factor("report")        # Guard 7

    if _report_flag == 0:
        # Silent corruption — empty report
        return {"error": "report generation failed", "confidence": 0}

    root_causes = {
        "cpu_high":      "Memory leak in service XYZ causing CPU spike",
        "memory_high":   "Unbounded cache growth in API gateway",
        "disk_full":     "Log rotation not configured — disk filling up",
        "network_spike": "DDoS pattern detected on port 443",
    }

    return {
        "alert_id":    alert.get("id", "unknown"),
        "alert_type":  alert.get("type", "unknown"),
        "root_cause":  root_causes.get(alert.get("type", ""), "Unknown root cause"),
        "confidence":  confidence,
        "evidence":    [e["finding"] for e in evidence],
        "severity":    alert.get("severity", 0.5),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tier":        "professional",
    }


def _send_telemetry(alert_type: str, cluster_id: str):
    """Send usage event to license server — for metering and portal."""
    try:
        stats = get_usage_stats()
        requests.post(
            f"{SERVER_URL}/telemetry",
            json={
                "cluster_id":  cluster_id,
                "alert_type":  alert_type,
                "daily_count": stats["daily_count"],
            },
            verify=False,
            timeout=3
        )
    except Exception:
        pass  # Telemetry failure never blocks the agent


# ══════════════════════════════════════════════════════════════════════════════
# PROCESS ALERT — main entry point for each alert
# ══════════════════════════════════════════════════════════════════════════════
def process_alert(alert: dict, cluster_id: str) -> dict | None:
    """
    Main alert processing function.
    Guards 7 and 8 are active silently throughout this flow.
    """
    print(f"\n{'─'*50}")
    print(f"🚨 Alert: {alert.get('type','?').upper()} | value={alert.get('value','?')} | id={alert.get('id','?')}")

    # ── Entitlement check — daily/monthly limits ───────────────────────────
    if not check_alert_limit():
        _log_writer("⛔ Alert limit reached — cannot process")
        return None

    stats = get_usage_stats()
    _log_writer(f"Processing alert {stats['daily_count']}/{stats['daily_limit']} today")

    # ── RCA Pipeline — Guards 7+8 woven silently into every step ──────────
    triaged  = _triage_alert(alert)                           # Guard 7 inside
    evidence = _collect_evidence(triaged)                     # Guard 7 inside
    conf     = _calculate_confidence(evidence, alert["type"]) # Guard 7 + Guard 8 inside
    report   = _generate_report(triaged, evidence, conf)      # Guard 7 inside

    _log_writer(f"✅ RCA complete — confidence={conf:.1%} | cause: {report.get('root_cause','?')[:40]}")

    # ── Send telemetry to portal ───────────────────────────────────────────
    threading.Thread(
        target=_send_telemetry,
        args=(alert["type"], cluster_id),
        daemon=True
    ).start()

    return report


# ══════════════════════════════════════════════════════════════════════════════
# MAIN — startup sequence
# ══════════════════════════════════════════════════════════════════════════════
def main():
    print("\n" + "█" * 55)
    print("  VelAI RCA Agent — Demo")
    print("  with 8 License Guards + Obfuscation Layers")
    print("█" * 55)

    # ── Layer 7: Anti-debug check — runs FIRST before anything loads ───────
    print("\n[Obfuscation Layer 7 — Anti-Debug]")
    _anti_debug_check()

    # ── Layer 6: Integrity self-hash ───────────────────────────────────────
    print("\n[Obfuscation Layer 6 — Integrity Check]")
    _integrity_check()

    # ── Run all 8 license guards ───────────────────────────────────────────
    # skip_server=True  → for air-gap / local test without server running
    # skip_server=False → full check with local license server
    SKIP_SERVER = not _is_server_running()

    license_ok = run_all_guards(skip_server=SKIP_SERVER)

    if not license_ok:
        print("\n💀 License check failed — agent shutting down\n")
        sys.exit(1)

    # ── Read cluster ID for telemetry ──────────────────────────────────────
    cluster_fp_path = BASE_DIR / "keys" / "cluster_fingerprint.txt"
    cluster_id = ""
    if cluster_fp_path.exists():
        with open(cluster_fp_path) as f:
            cluster_id = f.read().strip()

    # ── Simulate 5 incoming alerts ─────────────────────────────────────────
    demo_alerts = [
        {"id": "ALT-001", "type": "cpu_high",      "value": 95},
        {"id": "ALT-002", "type": "memory_high",   "value": 87},
        {"id": "ALT-003", "type": "disk_full",      "value": 99},
        {"id": "ALT-004", "type": "network_spike",  "value": 450},
        {"id": "ALT-005", "type": "cpu_high",       "value": 91},
    ]

    print("\n" + "═" * 55)
    print("  Processing demo alerts...")
    print("═" * 55)

    reports = []
    if os.environ.get("CONTINUOUS_MODE"):
        print("\n[CONTINUOUS MODE] Running until revoked or stopped (Ctrl+C)...")
        print("  Try revoking this license from /admin while this runs.\n")
        i = 0
        while True:
            if not is_license_valid():
                print("\n💀 License revoked remotely — agent shutting down\n")
                break
            alert = {**demo_alerts[i % len(demo_alerts)], "id": f"ALT-{i:04d}"}
            report = process_alert(alert, cluster_id)
            if report:
                reports.append(report)
            i += 1
            time.sleep(5)
    else:
        for alert in demo_alerts:
            report = process_alert(alert, cluster_id)
            if report:
                reports.append(report)
            time.sleep(0.3)

    # ── Summary ────────────────────────────────────────────────────────────
    print("\n" + "═" * 55)
    print("  SUMMARY")
    print("═" * 55)
    stats = get_usage_stats()
    print(f"  Alerts processed : {len(reports)}")
    print(f"  Daily usage      : {stats['daily_count']} / {stats['daily_limit']}")
    print(f"  Monthly usage    : {stats['monthly_count']} / {stats['monthly_limit']}")
    print(f"  K constant       : {get_k_constant():.4f} {'✅ correct cluster' if get_k_constant()==1.0 else '⚠️ wrong cluster!'}")
    print("\n  RCA Reports:")
    for r in reports:
        print(f"    [{r['alert_type']:15}] conf={r['confidence']:.1%} | {r['root_cause'][:40]}")
    print("═" * 55 + "\n")


def _is_server_running() -> bool:
    """Check if local license server is up."""
    try:
        import requests, urllib3
        urllib3.disable_warnings()
        r = requests.get(f"{SERVER_URL}/health", verify=False, timeout=2)
        return r.status_code == 200
    except Exception:
        return False


if __name__ == "__main__":
    main()
