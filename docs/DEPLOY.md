# Deployment

GEO-QSEC runs as Docker Compose on one Linux server. Every service needs outbound internet: Galmon is reached on TCP 10000.

## 1. Start

```bash
cp .env.example .env
sed -i "s/change-me/$(openssl rand -hex 24)/" .env    # API token
# change GEOKMS_PORT in .env if 8010 is taken on your host
docker compose up -d --build
docker compose ps                                       # osnma, bridge, geo-kms: Up
docker compose logs -f bridge                           # "[OK  ] sats=..." after 2-4 min
```

The zone drawn in the dashboard (✎ Define zone → click → radius → Save) is stored in `./data/zones.json`.

## 2. HTTPS reverse proxy (needed for phone GPS)

Example with HAProxy (pfSense or any other host):
- **Backend:** `<server>:8010`, health check `GET /`.
- **Frontend:** HTTPS with a valid certificate, host ACL `geoqsec.example.com` → backend.
- **No SSO/forward-auth** in front of this host: it would redirect the phones and API calls. The token protects the API instead.

## 3. Links

- Dashboard: `https://geoqsec.example.com/dashboard?t=<token>`
- Phones: `https://geoqsec.example.com/phone?t=<token>&d=phone-01`. Use `phone-02`, `phone-03` and so on for more phones; up to 20 phones can enrol.

The token is kept in the browser tab's sessionStorage, so later reloads work without `?t=`. Do not show the URL with the token on a projector.

## 4. Token

`GEOKMS_TOKEN` in `.env` protects every endpoint except `/`, `/dashboard`, `/phone` and `/static/`. Send it as the `X-Token` header or `?t=`. If it is empty there is no protection; use that only on a closed LAN.

## 5. Useful commands

```bash
docker compose logs -f bridge                     # OK / FAIL every 2 s
docker compose --profile node up -d node-01       # virtual node loop
docker compose exec geo-kms python node.py --kms http://localhost:8000
docker compose restart osnma                      # if Galmon stalls
docker compose up -d --build                      # after code changes
docker compose down                               # stop (data/ is kept)
```

## 6. Fallback

The same compose file runs on a laptop with Docker. Build the images in advance and use a phone hotspot for internet. Phones then need HTTPS or the Chrome flag `unsafely-treat-insecure-origin-as-secure` for the laptop's address.
