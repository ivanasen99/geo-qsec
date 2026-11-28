#!/usr/bin/env python3
"""
GEO-QSEC bridge: reads the OSNMAlib status written by geoqsec_run.py and sends a
compact verdict to Geo-KMS (POST /station/status). Standard library only.

  python bridge.py --dry-run                                   # print only
  python bridge.py --kms http://localhost:8000/station/status

osnma_ok is true only when ALL of these hold:
  - OSNMAlib state is STARTED (public key + TESLA chain verified)
  - NMA status OPERATIONAL and chain status NOMINAL
  - at least --min-sats satellites have ephemeris (ADKD0) authenticated recently
  - no TESLA key, MACSEQ or tag failed verification in the last subframe
  - the status file is fresh (OSNMAlib writes it every 30 s)
"""

import argparse
import json
import os
import time
import urllib.request
from pathlib import Path

SECONDS_PER_WEEK = 604800


def gst_seconds(gst):
    wn, tow = gst
    return wn * SECONDS_PER_WEEK + tow


def load_status(path: Path, retries: int = 3):
    """The file is rewritten every subframe; retry if we catch it mid-write."""
    for _ in range(retries):
        try:
            with open(path) as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            time.sleep(0.3)
    return None


def evaluate(status: dict, file_age_s: float, args) -> dict:
    reasons = []

    meta = status.get("metadata", {})
    gst = meta.get("GST_subframe")
    lib_state = meta.get("OSNMAlib_status")

    osnma_status = status.get("OSNMA_status") or {}
    nma = osnma_status.get("nma_status") or {}
    pubkey = osnma_status.get("public_key_in_force") or {}

    verified = status.get("verified_OSNMA_material") or {}
    n_failed = sum(1 for item in verified.get("tags", []) if item.get("verification") is False)
    n_failed += sum(1 for item in verified.get("macseq", []) if item.get("verification") is False)
    n_failed += sum(1 for item in verified.get("tesla_key", []) if item.get("verification") is False)
    n_tags_ok = sum(1 for item in verified.get("tags", []) if item.get("verification") is True)

    auth_sats = []
    if gst:
        now = gst_seconds(gst)
        adkd0 = (status.get("authenticated_nav_data") or {}).get("ADKD0", {})
        for svid, block in adkd0.items():
            if now - gst_seconds(block["last_gst"]) <= args.fresh_s:
                auth_sats.append(int(svid))
    auth_sats.sort()

    if lib_state != "STARTED":
        reasons.append(f"OSNMAlib state {lib_state}")
    if nma.get("nmas") != "OPERATIONAL":
        reasons.append(f"NMAS {nma.get('nmas')}")
    if nma.get("cpks") != "NOMINAL":
        reasons.append(f"CPKS {nma.get('cpks')}")
    if len(auth_sats) < args.min_sats:
        reasons.append(f"only {len(auth_sats)} authenticated satellites (need {args.min_sats})")
    if n_failed:
        reasons.append(f"{n_failed} OSNMA verification(s) FAILED - possible data manipulation")
    if file_age_s > args.max_age_s:
        reasons.append(f"status is {file_age_s:.0f} s old")

    return {
        "osnma_ok": not reasons,
        "reasons": reasons,
        "osnmalib_state": lib_state,
        "nmas": nma.get("nmas"),
        "cpks": nma.get("cpks"),
        "pkid": pubkey.get("npkid"),
        "n_auth_sats": len(auth_sats),
        "auth_sats": auth_sats,
        "n_tags_ok": n_tags_ok,
        "n_failed": n_failed,
        "gst": gst,
        "age_s": round(file_age_s, 1),
        "source": meta.get("input_module"),
    }


def post(url: str, payload: dict, token: str = ""):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Token"] = token
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=3) as resp:
        try:
            return json.loads(resp.read() or b"{}")
        except json.JSONDecodeError:
            return {}


def main():
    parser = argparse.ArgumentParser(description="GEO-QSEC OSNMA -> Geo-KMS bridge")
    parser.add_argument("--status", default=str(Path.home() / "geoqsec" / "last_state.json"))
    parser.add_argument("--kms", default="http://localhost:8000/station/status")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--min-sats", type=int, default=4)
    parser.add_argument("--fresh-s", type=int, default=90, help="max age of authenticated ADKD0 data, GST seconds")
    parser.add_argument("--max-age-s", type=int, default=90, help="max age of the status file, wall-clock seconds")
    parser.add_argument("--dry-run", action="store_true", help="print only, do not POST")
    parser.add_argument("--once", action="store_true", help="evaluate once and exit")
    parser.add_argument("--attack-flag", default="/tmp/geoqsec_attack",
                        help="flag file read by geoqsec_run.py; mirrored from the Geo-KMS dashboard switch")
    parser.add_argument("--token", default=os.environ.get("GEOKMS_TOKEN", ""),
                        help="Geo-KMS API token (env GEOKMS_TOKEN)")
    parser.add_argument("--no-attack-sync", action="store_true",
                        help="do not mirror the dashboard attack switch to the flag file")
    args = parser.parse_args()

    path = Path(args.status).expanduser()
    last_line = None
    while True:
        if path.exists():
            status = load_status(path)
            age = time.time() - path.stat().st_mtime
            payload = evaluate(status, age, args) if status else {
                "osnma_ok": False, "reasons": ["status file unreadable"], "age_s": round(age, 1)}
        else:
            payload = {"osnma_ok": False, "reasons": [f"no status file at {path}"]}

        verdict = "OK  " if payload["osnma_ok"] else "FAIL"
        line = (f"[{verdict}] sats={payload.get('n_auth_sats')} tags_ok={payload.get('n_tags_ok')} "
                f"failed={payload.get('n_failed')} gst={payload.get('gst')} age={payload.get('age_s')}s"
                + (f" | {'; '.join(payload['reasons'])}" if payload["reasons"] else ""))
        if line != last_line:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            last_line = line

        if not args.dry_run:
            try:
                reply = post(args.kms, payload, args.token)
                if not args.no_attack_sync and "attack" in reply:
                    flag = Path(args.attack_flag)
                    if reply["attack"] and not flag.exists():
                        flag.touch()
                        print(time.strftime("%H:%M:%S"), "dashboard switched the attack ON", flush=True)
                    elif not reply["attack"] and flag.exists():
                        flag.unlink()
                        print(time.strftime("%H:%M:%S"), "dashboard switched the attack OFF", flush=True)
            except Exception as e:  # KMS down must never crash the bridge
                print(time.strftime("%H:%M:%S"), f"POST to {args.kms} failed: {e}", flush=True)

        if args.once:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
