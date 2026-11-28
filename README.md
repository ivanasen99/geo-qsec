<p align="center"><img src="docs/images/logo.png" width="140" alt="GEO-QSEC logo"></p>

<h1 align="center">GEO-QSEC</h1>
<p align="center"><b>Keys only for the right place.</b><br>
Location-authenticated, quantum-safe key management for Europe's space-based secure communications.</p>

<p align="center">12th CASSINI Hackathon · EU Space for Peace & Resilience · Challenge 1: Cybersecurity for space-based strategic enablers · Gabrovo, Bulgaria</p>

![Cover](docs/images/cover.png)

## What it does

A key management system usually decides who gets a key by identity alone. **GEO-QSEC's Geo-KMS also asks *where* the terminal is, and whether the satellite signals around it can be trusted.** A key is released only if:

1. **Galileo OSNMA** confirms that the Galileo navigation data in the area are authentic. A reference station verifies Galileo's own signatures: an ECDSA P-256 root key, a TESLA key chain and HMAC-SHA-256 tags.
2. **The terminal is inside its authorised zone**, moves plausibly and does not use a mock-location provider.
3. **The quantum link is healthy**: the QKD error rate (QBER) is below the abort threshold.
4. **The device is not flagged as compromised.** A fixed node that is moved is blocked.

Each decision is a transparent **trust score** with plain-language reasons. Session keys are a **hybrid** of a QKD key and an **ML-KEM-768** (NIST FIPS 203) post-quantum secret, bound to the parties, the zone and a 5-minute time window:

```
K_session = HKDF-SHA256( K_QKD || K_ML-KEM , info = master|slave|zone|window|nonce|policy )
```

If the reference station detects manipulated Galileo data, **every terminal in the area is refused** (fail closed).

| Normal operation | Attack on Galileo navigation data |
|---|---|
| ![Granted](docs/images/dashboard-granted.png) | ![Attack](docs/images/dashboard-attack.png) |

## Architecture

![Architecture](docs/images/architecture.png)

| Service | Role |
|---|---|
| `osnma` | [OSNMAlib](https://github.com/Algafix/OSNMA) verifies live Galileo OSNMA data from the Galmon network (`osnma/geoqsec_run.py`). Writes `last_state.json` and can inject a navigation-data attack for the demo |
| `bridge` | Turns the OSNMAlib status into a verdict (OK / FAIL + reasons) every 2 s and posts it to the Geo-KMS (`osnma/bridge.py`) |
| `geo-kms` | FastAPI service (`kms/geo_kms.py`): trust score, ETSI GS QKD 014 API, emulated QKD key pool, ML-KEM-768 via liboqs, hybrid keys, dashboard and phone page |
| `node-01` (optional) | Virtual fixed node doing a hybrid key exchange in a loop (`kms/node.py`) |

## Quick start

```bash
git clone https://github.com/<you>/geo-qsec.git && cd geo-qsec
cp .env.example .env && sed -i "s/change-me/$(openssl rand -hex 24)/" .env
docker compose up -d --build            # first build ~5-10 min (liboqs is compiled)
docker compose logs -f bridge           # wait for "[OK  ] sats=..." (2-4 min)
```

- Dashboard: `http://<host>:8010/dashboard?t=<GEOKMS_TOKEN>`
- Phones: `https://<host>/phone?t=<GEOKMS_TOKEN>&d=phone-01`. Phones need HTTPS for GPS, so put a reverse proxy in front.
  - Any name `phone-xx` enrols itself as a mobile terminal.
- Optional virtual node: `docker compose --profile node up -d node-01`

Deployment details (HAProxy, token, ports): [docs/DEPLOY.md](docs/DEPLOY.md).

## API (main endpoints)

| Endpoint | Purpose |
|---|---|
| `POST /station/status` | OSNMA verdict from the bridge |
| `POST /terminal/report` | Position report from a mobile terminal |
| `GET /api/v1/keys/{slave}/enc_keys` | ETSI GS QKD 014: get a key (caller in `X-SAE-ID`) |
| `GET /api/v1/keys/{master}/dec_keys?key_ID=` | ETSI GS QKD 014: fetch the same key (one-time use) |
| `POST /hybrid/{slave}/enc_keys` | Hybrid QKD + ML-KEM-768 key (body: `{"mlkem_pk": base64}`) |
| `GET /state` | Everything the dashboard shows |
| `POST /admin/zone/{zone}` | Define the zone `{lat, lon, radius_m, name}` (saved to `data/zones.json`) |
| `POST /admin/attack?on=`, `/admin/qber?qber=`, `/admin/move/{sae}`, `/admin/reset` | Demo controls |

Every call except `/`, `/dashboard`, `/phone` and `/static/` needs the `X-Token` header (or `?t=`) when `GEOKMS_TOKEN` is set.

## Demo scenarios

| # | Scenario | Expected result |
|---|---|---|
| 1 | Normal operation | Keys granted, hybrid key MATCH, AES-256-GCM message decrypted |
| 2 | Phone leaves the zone | DENY: outside zone, distance shown |
| 3 | Fixed node moved 2 km | DENY, node blocked until reset |
| 4 | Navigation data modified in the data path (software only, no RF) | OSNMA tags fail within ~60 s and all keys are refused. Recovery ~60 s after the attack stops |
| 5 | QKD eavesdropping (QBER 15%) | QKD link aborted, no keys |

The ~60 s comes from OSNMA itself: TESLA keys are disclosed about 30 s after the data they authenticate.

## Real vs emulated

| Real | Emulated |
|---|---|
| Live Galileo OSNMA data and signature verification | QKD key generation (ETSI 014 interface is real) |
| ML-KEM-768 key exchange (liboqs) | IRIS² link (mobile data / Wi-Fi) |
| Phone GNSS positions | The navigation-data attack (in software, no radio emission) |
| HKDF, AES-256-GCM, trust score, dashboard | node-01 is a virtual fixed node |

## Roadmap

- OSNMA on the terminal itself (OSNMA-capable receivers, Android raw navigation bits)
- Real QKD key managers over ETSI 014 (EuroQCI testbeds)
- Mutual TLS with per-device certificates, keys in an HSM
- Several reference stations with cross-checks

## Development during the hackathon

<!-- Fill in honestly before submission: what was written during the weekend, by whom, and what (if anything) was prepared as research before the event, as agreed with the local organisers. Keep it consistent with the commit history. -->

## Team

| Name | Role |
|---|---|
| Ivan Kazanlakliev | Tech lead: security, networks, OSNMA, Geo-KMS |
| Kaloyan Tsankov | Product & Business Lead |
| Deyvid Vasilev  | Pitch & Market Research Lead |
| Krisi Georgieva | Frontend & UX Engineer |

## Acknowledgements and licences

- **[OSNMAlib](https://github.com/Algafix/OSNMA)** (EUPL-1.2) by Aleix Galan-Figueras et al. (KU Leuven): the Galileo OSNMA verifier. It is cloned at a pinned commit during the Docker build.
- **[Galmon](https://galmon.eu)**: open network of GNSS receivers providing live Galileo navigation data.
- **[liboqs / liboqs-python](https://openquantumsafe.org)** (MIT): ML-KEM-768.
- **[FastAPI](https://fastapi.tiangolo.com)**, **[cryptography](https://cryptography.io)**, **[Leaflet](https://leafletjs.com)** (BSD-2-Clause), map data **© OpenStreetMap contributors**.
- Galileo is the European Union's global navigation satellite system. This project is not affiliated with or endorsed by the EU or EUSPA.

GEO-QSEC is released under the **European Union Public Licence v1.2** ([LICENSE](LICENSE)).
