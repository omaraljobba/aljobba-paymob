# Paymob endpoint on Render

Why: Paymob refuses `/auth/tokens` from Cloudflare's shared outbound addresses
(429 "Too many attempts"). Render gives the service its own outbound address.

## What to create

1. A **private** GitHub repo on his account, e.g. `aljobba-paymob`, holding
   `server.js` (and optionally `package.json`, `render.yaml`).
2. Render > New > Web Service > connect that repo.
   - Runtime: Node, Build command: none, Start command: `node server.js`
   - Plan: Free, Region: Frankfurt (closest to Egypt/EU Paymob)
   - Health check path: `/health`
3. Environment variables (Dashboard > Environment):
   - `PAYMOB_MODE` = `test`
   - `PAYMOB_INTEGRATION_ID` = `6118375`
   - `PAYMOB_API_KEY` = from the vault entry "Paymob API key"
   - `PAYMOB_HMAC` = from the vault entry "Paymob HMAC secret"
   - `GAME_URL` = `https://aljobba.surge.sh/`
   - `PUBLIC_URL` = the service URL Render shows (`https://aljobba-paymob.onrender.com`)
4. In Paymob's dashboard, set the transaction callback/webhook to
   `<PUBLIC_URL>/paymob/callback` and the redirect to `<PUBLIC_URL>/paymob/redirect`.

## Known limits on the free plan

- The service **sleeps after ~15 minutes idle**; the first request afterwards
  takes ~30s to wake. Checkout creation must therefore tolerate a slow first
  call (the game should show "بيجهّز الدفع…" rather than an error).
- The filesystem is **ephemeral**: `ORDERS_FILE` is lost on restart or deploy.
  For test mode that is fine. Before real charging, pick one:
  - Render persistent disk (paid plan) mounted at `/var/data`, with
    `ORDERS_FILE=/var/data/orders.json`, or
  - the existing Neon Postgres (add a tiny `orders` table and swap the store).

## Test after deploy

    curl https://<service>/health
    curl -X POST https://<service>/orders -H 'Content-Type: application/json' -d '{"pack":"p300"}'

Expect `{"ok":true,...}` with a Paymob checkout link in test mode.
