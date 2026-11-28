#!/usr/bin/env python3
"""
GEO-QSEC Geo-KMS v1 - location-gated key management (Docker service `geo-kms`).

Before any key leaves this service it checks that the requesting device is provably
where it should be: Galileo OSNMA status from bridge.py, geofence, plausibility of the
position, device registry and the (emulated) QKD link. The decision is a weighted trust
score with per-component minimums.

Run:   uvicorn geo_kms:app --host 0.0.0.0 --port 8000
Docs:  http://localhost:8000/docs

Endpoints
  POST /station/status                         <- bridge.py (OSNMA verdict)
  POST /terminal/report                        <- phone / terminals (position)
  GET  /api/v1/keys/{slave_SAE_ID}/status      ETSI GS QKD 014
  GET  /api/v1/keys/{slave_SAE_ID}/enc_keys    ETSI GS QKD 014, caller in header X-SAE-ID
  GET  /api/v1/keys/{master_SAE_ID}/dec_keys   ETSI GS QKD 014, ?key_ID=..., caller in X-SAE-ID
  POST /hybrid/{slave_SAE_ID}/enc_keys         QKD + ML-KEM-768 hybrid key (body: {"mlkem_pk": b64})
  GET  /decide/{sae_id}                        dry-run decision (for the dashboard / phone)
  GET  /state, GET /events (SSE)               for the dashboard
  POST /admin/zone/{zone} (JSON), /admin/forget/{sae_id}, /admin/move/{sae_id},
       /admin/zone/{zone}/radius, /admin/attack, /admin/qber, /admin/reset   demo controls

X-SAE-ID stands in for the mutual-TLS client certificate that ETSI 014 uses to identify SAEs.
"""

import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
import uuid
from collections import deque
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse

try:
    import oqs  # liboqs-python; first import may compile liboqs
    OQS_OK = True
except Exception:  # noqa: BLE001
    oqs = None
    OQS_OK = False

try:
    import paho.mqtt.client as mqtt
except Exception:  # noqa: BLE001
    mqtt = None

CONFIG_PATH = Path(os.environ.get("GEOKMS_CONFIG", Path(__file__).with_name("kms_config.json")))
CFG = json.loads(CONFIG_PATH.read_text())
DATA_DIR = Path(os.environ.get("GEOKMS_DATA", Path(__file__).with_name("data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
ZONES_FILE = DATA_DIR / "zones.json"          # zones saved from the dashboard override the config
if ZONES_FILE.exists():
    try:
        CFG["zones"].update(json.loads(ZONES_FILE.read_text()))
    except Exception as e:  # noqa: BLE001
        print(f"ignoring unreadable {ZONES_FILE}: {e}")
TOKEN = os.environ.get("GEOKMS_TOKEN", "")    # if set, every API call needs it (header X-Token or ?t=)
POLICY = CFG["policy"]
KME_ID = "geo-kms-01"
KEM_ALG = "ML-KEM-768"

lock = threading.RLock()


# ----------------------------------------------------------------------------- helpers

def now() -> float:
    return time.time()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def distance_m(lat1, lon1, lat2, lon2) -> float:
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"GEO-QSEC v1") -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


# ----------------------------------------------------------------------------- state

class State:
    def __init__(self):
        self.station = None            # last payload from bridge.py
        self.station_rx = 0.0
        self.terminals = {}            # sae_id -> last report (+ derived flags)
        self.moved = {}                # sae_id -> (lat, lon) overridden position
        self.compromised = {}          # sae_id -> reason
        self.radius = {z: v["radius_m"] for z, v in CFG["zones"].items()}
        self.qkd_pool = deque(maxlen=CFG["qkd_emulator"]["pool_size"])
        self.qber = CFG["qkd_emulator"]["qber"]
        self.keys = {}                 # key_ID -> {key, master, slave, created, kind}
        self.events = deque(maxlen=300)
        self.last_decision = None
        self.decisions = {}            # sae_id -> last decision
        self.attack = False            # demo switch, mirrored by bridge.py into the attack flag file read by OSNMAlib
        self.subscribers = []


S = State()


# ----------------------------------------------------------------------------- events / MQTT

mqtt_client = None
if mqtt is not None and CFG.get("mqtt", {}).get("enabled"):
    try:
        mqtt_client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="geo-kms")
        mqtt_client.connect(os.environ.get("GEOKMS_MQTT_HOST", CFG["mqtt"]["host"]), CFG["mqtt"]["port"], keepalive=30)
        mqtt_client.loop_start()
    except Exception as e:  # noqa: BLE001
        print(f"MQTT not available ({e}); continuing without it")
        mqtt_client = None


def emit(kind: str, **data):
    event = {"t": round(now(), 3), "kind": kind, **data}
    with lock:
        S.events.append(event)
        for q in list(S.subscribers):
            q.append(event)
    if mqtt_client is not None:
        try:
            mqtt_client.publish("geoqsec/events", json.dumps(event))
            if kind == "decision":
                door = "GRANT" if data.get("granted") else "DENY:" + "; ".join(data.get("reasons", []))[:200]
                mqtt_client.publish("geoqsec/door", door)
        except Exception:  # noqa: BLE001
            pass
    return event


# ----------------------------------------------------------------------------- emulated QKD link

def qkd_refill_loop():
    qcfg = CFG["qkd_emulator"]
    interval = 1.0 / max(qcfg["keys_per_second"], 0.1)
    while True:
        with lock:
            if S.qber < qcfg["qber_abort"] and len(S.qkd_pool) < S.qkd_pool.maxlen:
                S.qkd_pool.append(secrets.token_bytes(32))
        time.sleep(interval)


for _ in range(50):
    S.qkd_pool.append(secrets.token_bytes(32))
threading.Thread(target=qkd_refill_loop, daemon=True).start()


def take_qkd_key() -> bytes | None:
    with lock:
        return S.qkd_pool.popleft() if S.qkd_pool else None


# ----------------------------------------------------------------------------- decision

def registered_position(sae_id: str):
    """Stationary devices without their own lat/lon sit at the centre of their zone."""
    dev = CFG["devices"][sae_id]
    zone = CFG["zones"][dev["zone"]]
    return dev.get("lat", zone["lat"]), dev.get("lon", zone["lon"])


def device_position(sae_id: str):
    dev = CFG["devices"][sae_id]
    if dev["type"] == "stationary":
        lat, lon = S.moved.get(sae_id, registered_position(sae_id))
        return lat, lon, "registered"
    rep = S.terminals.get(sae_id)
    if rep is None:
        return None, None, None
    return rep["lat"], rep["lon"], rep.get("source", "gps")


def evaluate(sae_id: str, client_time: float | None = None) -> dict:
    """Trust score for one SAE. Never raises; returns a decision dict."""
    reasons = []
    comp = {"gnss": 100, "qkd": 100, "net": 100, "dev": 100, "time": 100}
    t = now()

    with lock:
        dev = CFG["devices"].get(sae_id)
        if dev is None:
            return {"sae_id": sae_id, "granted": False, "score": 0, "components": {k: 0 for k in comp},
                    "reasons": ["device not registered"], "t": t}
        if sae_id in S.compromised:
            comp["dev"] = 0
            reasons.append(f"device blocked: {S.compromised[sae_id]}")

        # --- Galileo OSNMA (site reference) ---
        st, age = S.station, t - S.station_rx
        if st is None or age > POLICY["station_max_age_s"]:
            comp["gnss"] = 0
            reasons.append("no fresh Galileo OSNMA status" + (f" ({age:.0f} s old)" if st else ""))
        elif not st.get("osnma_ok"):
            comp["gnss"] = 0
            reasons.append("Galileo OSNMA: " + ("; ".join(st.get("reasons", [])) or "not authenticated"))

        # --- position ---
        zone_name = dev["zone"]
        zone = CFG["zones"][zone_name]
        lat, lon, source = device_position(sae_id)
        dist = None
        if lat is None:
            comp["gnss"] = 0
            reasons.append("no position report")
        else:
            if dev["type"] == "mobile":
                rep = S.terminals[sae_id]
                rep_age = t - rep["rx"]
                if rep_age > POLICY["terminal_max_age_s"]:
                    comp["gnss"] = 0
                    reasons.append(f"position report is {rep_age:.0f} s old")
                if source == "mock":
                    comp["gnss"] = 0
                    reasons.append("position comes from a mock-location provider")
                if rep.get("implausible"):
                    comp["gnss"] = 0
                    reasons.append(rep["implausible"])
                acc = rep.get("accuracy_m")
                if acc is not None and acc > POLICY["max_accuracy_m"]:
                    comp["gnss"] = min(comp["gnss"], 60)
                    reasons.append(f"position accuracy {acc:.0f} m is too poor")
                # a phone's own fix is not cryptographically authenticated
                comp["gnss"] = min(comp["gnss"], 85)
            dist = distance_m(lat, lon, zone["lat"], zone["lon"])
            if dist > S.radius[zone_name]:
                comp["gnss"] = 0
                reasons.append(f"outside zone '{zone_name}' ({dist:.0f} m from centre, limit {S.radius[zone_name]:.0f} m)")
                if dev["type"] == "stationary" and sae_id not in S.compromised:
                    S.compromised[sae_id] = "stationary node left its perimeter"
                    comp["dev"] = 0
                    emit("alarm", sae_id=sae_id, message="stationary node left its perimeter - blocked")

        # --- emulated QKD link ---
        if S.qber >= CFG["qkd_emulator"]["qber_abort"]:
            comp["qkd"] = 0
            reasons.append(f"QKD link aborted (QBER {S.qber:.0%})")
        elif not S.qkd_pool:
            comp["qkd"] = 0
            reasons.append("no QKD key material available")

        # --- time ---
        if client_time is not None and abs(client_time - t) > POLICY["max_clock_skew_s"]:
            comp["time"] = 50
            reasons.append(f"client clock off by {client_time - t:+.0f} s")

    w = POLICY["weights"]
    score = round(sum(comp[k] * w[k] for k in w), 1)
    below_min = [k for k, m in POLICY["minimums"].items() if comp[k] < m]
    granted = score >= POLICY["threshold"] and not below_min and not (sae_id in S.compromised)
    if score < POLICY["threshold"] and not reasons:
        reasons.append(f"trust score {score} below {POLICY['threshold']}")

    return {"sae_id": sae_id, "granted": granted, "score": score, "components": comp,
            "below_minimum": below_min, "reasons": reasons, "zone": zone_name,
            "distance_m": None if dist is None else round(dist), "t": t}


def gate(sae_id: str, action: str, client_time: float | None = None) -> dict:
    decision = evaluate(sae_id, client_time)
    decision["action"] = action
    with lock:
        S.last_decision = decision
        S.decisions[sae_id] = decision
    emit("decision", **{k: decision[k] for k in ("sae_id", "action", "granted", "score", "components", "reasons")})
    return decision


def deny(decision: dict):
    raise HTTPException(status_code=403, detail={"message": "key request denied by Geo-KMS policy",
                                                 "decision": decision})


def c_geo(master: str, slave: str, zone: str, nonce: str) -> str:
    window = int(now() // 300) * 300
    return f"{master}|{slave}|{zone}|{window}|{nonce}|geo-qsec-policy-v1"


# ----------------------------------------------------------------------------- API

app = FastAPI(title="GEO-QSEC Geo-KMS", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

OPEN_PATHS = {"/", "/dashboard", "/phone", "/favicon.ico"}


@app.middleware("http")
async def require_token(request: Request, call_next):
    """Optional shared token for internet-facing deployments. Pages are public; the API is not."""
    if TOKEN and request.method != "OPTIONS" and request.url.path not in OPEN_PATHS \
            and not request.url.path.startswith("/static/"):
        given = request.headers.get("x-token") or request.query_params.get("t", "")
        if not hmac.compare_digest(given, TOKEN):
            return JSONResponse({"detail": "missing or wrong token"}, status_code=401)
    return await call_next(request)


@app.post("/station/status")
async def station_status(request: Request):
    payload = await request.json()
    with lock:
        previous = S.station.get("osnma_ok") if S.station else None
        S.station, S.station_rx = payload, now()
    if previous is not None and previous != payload.get("osnma_ok"):
        emit("osnma", osnma_ok=payload.get("osnma_ok"), reasons=payload.get("reasons", []))
    # bridge.py mirrors this flag into the attack flag file that geoqsec_run.py (OSNMAlib) reads
    return {"ok": True, "attack": S.attack}


@app.post("/terminal/report")
async def terminal_report(request: Request):
    rep = await request.json()
    sae_id = str(rep.get("device_id") or "")
    if sae_id not in CFG["devices"]:
        ae = CFG.get("auto_enroll", {})
        with lock:
            n_auto = sum(1 for d in CFG["devices"].values() if d.get("auto"))
            if not (ae.get("enabled") and re.fullmatch(ae.get("pattern", r"phone-[a-z0-9-]{1,24}"), sae_id)):
                raise HTTPException(404, "unknown device (name must look like phone-02)")
            if n_auto >= ae.get("max_devices", 20):
                raise HTTPException(429, "too many auto-enrolled devices; forget some on the dashboard")
            CFG["devices"][sae_id] = {"type": "mobile", "zone": ae.get("zone", "site"),
                                      "name": "Mobile terminal (auto-enrolled)", "auto": True}
        emit("admin", message=f"new mobile terminal enrolled: {sae_id}")
    if CFG["devices"][sae_id]["type"] != "mobile":
        raise HTTPException(403, "only mobile devices report their position")
    rep["rx"] = now()
    rep["lat"], rep["lon"] = float(rep["lat"]), float(rep["lon"])
    with lock:
        prev = S.terminals.get(sae_id)
        if prev:
            dt = max(rep["rx"] - prev["rx"], 1e-3)
            speed = distance_m(prev["lat"], prev["lon"], rep["lat"], rep["lon"]) / dt
            rep["speed_mps"] = round(speed, 1)
            if speed > POLICY["max_speed_mps"]:
                rep["implausible"] = f"impossible movement: {speed:.0f} m/s since the previous report"
            elif prev.get("implausible") and dt < POLICY["terminal_max_age_s"]:
                rep["implausible"] = prev["implausible"]  # keep the flag for one report window
        S.terminals[sae_id] = rep
    emit("position", sae_id=sae_id, lat=rep["lat"], lon=rep["lon"], source=rep.get("source"),
         implausible=rep.get("implausible"))
    return {"ok": True, "decision": evaluate(sae_id)}


@app.get("/api/v1/keys/{slave_sae_id}/status")
def etsi_status(slave_sae_id: str, x_sae_id: str = Header(default="unknown")):
    with lock:
        stored = len(S.qkd_pool)
    return {"source_KME_ID": KME_ID, "target_KME_ID": KME_ID, "master_SAE_ID": x_sae_id,
            "slave_SAE_ID": slave_sae_id, "key_size": 256, "stored_key_count": stored,
            "max_key_count": S.qkd_pool.maxlen, "max_key_per_request": 1,
            "max_key_size": 256, "min_key_size": 256, "max_SAE_ID_count": 0}


@app.api_route("/api/v1/keys/{slave_sae_id}/enc_keys", methods=["GET", "POST"])
def etsi_enc_keys(slave_sae_id: str, number: int = 1, x_sae_id: str = Header(...),
                  x_client_time: float | None = Header(default=None)):
    if slave_sae_id not in CFG["devices"]:
        raise HTTPException(400, "unknown slave SAE")
    decision = gate(x_sae_id, f"enc_keys -> {slave_sae_id}", x_client_time)
    if not decision["granted"]:
        deny(decision)
    out = []
    for _ in range(max(1, min(number, 4))):
        key = take_qkd_key()
        if key is None:
            raise HTTPException(503, "QKD key pool empty")
        key_id = str(uuid.uuid4())
        with lock:
            S.keys[key_id] = {"key": key, "master": x_sae_id, "slave": slave_sae_id,
                              "created": now(), "kind": "qkd"}
        out.append({"key_ID": key_id, "key": b64(key)})
    emit("key_issued", key_IDs=[k["key_ID"] for k in out], master=x_sae_id, slave=slave_sae_id)
    return {"keys": out}


@app.api_route("/api/v1/keys/{master_sae_id}/dec_keys", methods=["GET", "POST"])
def etsi_dec_keys(master_sae_id: str, key_ID: str, x_sae_id: str = Header(...),
                  x_client_time: float | None = Header(default=None)):
    with lock:
        rec = S.keys.get(key_ID)
    if rec is None or rec["master"] != master_sae_id or rec["slave"] != x_sae_id:
        raise HTTPException(404, "key_ID not found for this SAE pair")
    decision = gate(x_sae_id, f"dec_keys <- {master_sae_id}", x_client_time)
    if not decision["granted"]:
        deny(decision)
    with lock:
        S.keys.pop(key_ID, None)  # one-time use
    emit("key_delivered", key_ID=key_ID, to=x_sae_id)
    return {"keys": [{"key_ID": key_ID, "key": b64(rec["key"])}]}


@app.post("/hybrid/{slave_sae_id}/enc_keys")
async def hybrid_enc_keys(slave_sae_id: str, request: Request, x_sae_id: str = Header(...),
                          x_client_time: float | None = Header(default=None)):
    """K_session = HKDF-SHA256(K_QKD || K_PQC, info = C_geo). K_PQC comes from ML-KEM-768."""
    if not OQS_OK:
        raise HTTPException(501, "liboqs-python is not installed on this KMS")
    if slave_sae_id not in CFG["devices"]:
        raise HTTPException(400, "unknown slave SAE")
    body = await request.json()
    pk = base64.b64decode(body["mlkem_pk"])
    decision = gate(x_sae_id, f"hybrid enc_keys -> {slave_sae_id}", x_client_time)
    if not decision["granted"]:
        deny(decision)
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        ct, k_pqc = kem.encap_secret(pk)
    k_qkd = take_qkd_key()
    if k_qkd is None:
        raise HTTPException(503, "QKD key pool empty")
    key_id = str(uuid.uuid4())
    context = c_geo(x_sae_id, slave_sae_id, CFG["devices"][x_sae_id]["zone"], key_id)
    k_session = hkdf_sha256(k_qkd + k_pqc, context.encode())
    with lock:
        S.keys[key_id] = {"key": k_session, "master": x_sae_id, "slave": slave_sae_id,
                          "created": now(), "kind": "hybrid"}
    emit("key_issued", key_IDs=[key_id], master=x_sae_id, slave=slave_sae_id, key_type="hybrid",
         fingerprint=hashlib.sha256(k_session).hexdigest()[:16])
    # k_qkd travels here only because the QKD link is emulated; on real hardware the
    # master's own KME delivers it over the QKD link.
    return {"key_ID": key_id, "kem": KEM_ALG, "mlkem_ct": b64(ct), "k_qkd": b64(k_qkd),
            "c_geo": context, "kdf": "HKDF-SHA256(K_QKD || K_PQC, info=C_geo)"}


@app.get("/decide/{sae_id}")
def decide(sae_id: str):
    return evaluate(sae_id)


@app.get("/state")
def state():
    with lock:
        devices = {}
        for sid, dev in CFG["devices"].items():
            lat, lon, src = device_position(sid)
            devices[sid] = {**dev, "lat": lat, "lon": lon, "source": src,
                            "compromised": S.compromised.get(sid),
                            "report_age_s": None if sid not in S.terminals else round(now() - S.terminals[sid]["rx"], 1)}
        zones = {z: {**v, "radius_m": S.radius[z]} for z, v in CFG["zones"].items()}
        return {"server_time": now(), "attack": S.attack, "decisions": S.decisions,
                "terminals": {k: {kk: vv for kk, vv in v.items()} for k, v in S.terminals.items()},
                "station": S.station, "station_age_s": None if S.station is None else round(now() - S.station_rx, 1),
                "devices": devices, "zones": zones, "qkd": {"pool": len(S.qkd_pool), "qber": S.qber},
                "pqc": KEM_ALG if OQS_OK else None, "last_decision": S.last_decision,
                "events": list(S.events)[-50:], "policy": POLICY}


@app.get("/events")
async def events():
    import asyncio
    q = deque()
    with lock:
        S.subscribers.append(q)

    async def stream():
        try:
            while True:
                while q:
                    yield f"data: {json.dumps(q.popleft())}\n\n"
                await asyncio.sleep(0.25)
        finally:
            with lock:
                if q in S.subscribers:
                    S.subscribers.remove(q)

    return StreamingResponse(stream(), media_type="text/event-stream")


@app.post("/admin/move/{sae_id}")
def admin_move(sae_id: str, north_m: float = 2000.0):
    dev = CFG["devices"].get(sae_id)
    if dev is None or dev["type"] != "stationary":
        raise HTTPException(400, "only stationary devices can be moved")
    lat0, lon0 = registered_position(sae_id)
    with lock:
        S.moved[sae_id] = (lat0 + north_m / 111_320.0, lon0)
    emit("admin", message=f"{sae_id} physically moved {north_m:.0f} m north")
    return evaluate(sae_id)


@app.post("/admin/zone/{zone}/radius")
def admin_zone_radius(zone: str, radius_m: float):
    """Temporary radius change for the demo ('Shrink zone'); Reset restores the saved zone."""
    if zone not in CFG["zones"]:
        raise HTTPException(404, "unknown zone")
    with lock:
        S.radius[zone] = radius_m
    emit("admin", message=f"zone '{zone}' radius temporarily set to {radius_m:.0f} m")
    return {"zone": zone, "radius_m": radius_m}


@app.post("/admin/zone/{zone}")
async def admin_zone_save(zone: str, request: Request):
    """Define the zone from the dashboard map: {lat, lon, radius_m, name?}. Saved to data/zones.json."""
    body = await request.json()
    try:
        lat, lon, radius = float(body["lat"]), float(body["lon"]), float(body["radius_m"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(400, "lat, lon and radius_m are required numbers")
    if not (-90 <= lat <= 90 and -180 <= lon <= 180 and 5 <= radius <= 50_000):
        raise HTTPException(400, "values out of range")
    with lock:
        old = CFG["zones"].get(zone, {})
        CFG["zones"][zone] = {**old, "lat": lat, "lon": lon, "radius_m": radius,
                              "name": str(body.get("name") or old.get("name") or zone)[:60]}
        S.radius[zone] = radius
        S.moved.clear()
        S.compromised.clear()
        saved = {z: v for z, v in CFG["zones"].items()}
    ZONES_FILE.write_text(json.dumps(saved, indent=2, ensure_ascii=False))
    emit("admin", message=f"zone '{zone}' saved: {lat:.6f}, {lon:.6f}, r={radius:.0f} m")
    return CFG["zones"][zone]


@app.post("/admin/qber")
def admin_qber(qber: float):
    with lock:
        S.qber = qber
    emit("admin", message=f"QKD QBER set to {qber:.0%}")
    return {"qber": qber}


@app.post("/admin/reset")
def admin_reset():
    with lock:
        S.moved.clear()
        S.compromised.clear()
        S.radius = {z: v["radius_m"] for z, v in CFG["zones"].items()}
        S.qber = CFG["qkd_emulator"]["qber"]
        S.attack = False
        S.decisions.clear()
        S.last_decision = None
        for rep in S.terminals.values():
            rep.pop("implausible", None)
    emit("admin", message="demo reset")
    return {"ok": True}


@app.post("/admin/forget/{sae_id}")
def admin_forget(sae_id: str):
    """Remove a mobile terminal from the map (auto-enrolled ones are deleted, configured ones only lose their position)."""
    with lock:
        dev = CFG["devices"].get(sae_id)
        if dev is None or dev["type"] != "mobile":
            raise HTTPException(404, "no such mobile device")
        S.terminals.pop(sae_id, None)
        S.decisions.pop(sae_id, None)
        S.compromised.pop(sae_id, None)
        if dev.get("auto"):
            del CFG["devices"][sae_id]
    emit("admin", message=f"mobile terminal forgotten: {sae_id}")
    return {"ok": True}


@app.post("/admin/attack")
def admin_attack(on: bool):
    with lock:
        S.attack = on
    emit("admin", message="ATTACK ON: Galileo navigation data are being modified" if on
         else "attack OFF: authentic Galileo data")
    return {"attack": on}


@app.post("/admin/node_exchange")
def admin_node_exchange(master: str = "node-01", slave: str = "dashboard"):
    """One full exchange in-process (same checks as node.py), for the dashboard button."""
    steps = []
    decision = gate(master, f"hybrid enc_keys -> {slave}")
    if not decision["granted"]:
        return {"granted": False, "decision": decision, "steps": steps}
    k_qkd = take_qkd_key()
    if k_qkd is None:
        raise HTTPException(503, "QKD key pool empty")
    key_id = str(uuid.uuid4())
    context = c_geo(master, slave, CFG["devices"][master]["zone"], key_id)
    if OQS_OK:
        with oqs.KeyEncapsulation(KEM_ALG) as node_kem:
            pk = node_kem.generate_keypair()
            with oqs.KeyEncapsulation(KEM_ALG) as kms_kem:
                ct, k_pqc_kms = kms_kem.encap_secret(pk)
            k_pqc_node = node_kem.decap_secret(ct)
        steps.append(f"ML-KEM-768: pk {len(pk)} B, ct {len(ct)} B, shared secret {len(k_pqc_node)} B")
    else:
        k_pqc_kms = k_pqc_node = b""
        steps.append("ML-KEM-768 not installed: QKD-only key")
    k_node = hkdf_sha256(k_qkd + k_pqc_node, context.encode())
    k_kms = hkdf_sha256(k_qkd + k_pqc_kms, context.encode())
    steps.append(f"K_QKD {hashlib.sha256(k_qkd).hexdigest()[:12]}... (emulated QKD, ETSI 014)")
    steps.append(f"C_geo {context}")
    nonce = os.urandom(12)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    message = f"Encrypted report from {master} at {time.strftime('%H:%M:%S')}"
    ct_msg = AESGCM(k_node).encrypt(nonce, message.encode(), key_id.encode())
    receiver = gate(slave, f"dec_keys <- {master}")
    if not receiver["granted"]:
        return {"granted": False, "decision": receiver, "steps": steps}
    plain = AESGCM(k_kms).decrypt(nonce, ct_msg, key_id.encode()).decode()
    fp_node, fp_kms = hashlib.sha256(k_node).hexdigest()[:16], hashlib.sha256(k_kms).hexdigest()[:16]
    steps.append(f"K_session {fp_node} at {master}, {fp_kms} at {slave}: {'MATCH' if fp_node == fp_kms else 'MISMATCH'}")
    steps.append(f"AES-256-GCM: {len(ct_msg)} B ciphertext, decrypted: \"{plain}\"")
    emit("key_issued", key_IDs=[key_id], master=master, slave=slave, key_type="hybrid", fingerprint=fp_node)
    return {"granted": True, "decision": decision, "key_ID": key_id, "steps": steps, "plaintext": plain}


STATIC = Path(__file__).parent
if (STATIC / "static").is_dir():
    from fastapi.staticfiles import StaticFiles
    app.mount("/static", StaticFiles(directory=STATIC / "static"), name="static")


@app.get("/dashboard")
def dashboard_page():
    return FileResponse(STATIC / "dashboard.html")


@app.get("/phone")
def phone_page():
    return FileResponse(STATIC / "phone.html")


@app.get("/")
def root():
    return JSONResponse({"service": "GEO-QSEC Geo-KMS", "pqc": KEM_ALG if OQS_OK else "not installed",
                         "docs": "/docs", "state": "/state"})
