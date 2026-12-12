# Exposing AegisTriage Webhooks Safely Over HTTPS

By default, AegisTriage binds its built-in webhook listener to `127.0.0.1:8080` (localhost only). That means only tools running on the **same computer** can reach it—keeping your `X-Aegis-Token` secret safe from network eavesdropping.

If you need a **remote Splunk server, cloud app, or another machine on your network** to send alerts to AegisTriage, **never expose plain HTTP (`http://0.0.0.0:8080`) directly**, because plain HTTP sends your secret token unencrypted. Instead, use one of the two easy HTTPS options below.

---

## Option 1: Caddy Reverse Proxy (Automatic HTTPS Certificates)

**Caddy** is a lightweight web server that automatically obtains free Let's Encrypt SSL/TLS certificates and forwards encrypted `https://` traffic to `127.0.0.1:8080`.

1. Keep `WEBHOOK_HOST=127.0.0.1` and `WEBHOOK_PORT=8080` in `.env` (never bind AegisTriage directly to `0.0.0.0`).
2. Install Caddy ([caddyserver.com](https://caddyserver.com/docs/install)).
3. Open [`deploy/Caddyfile`](../deploy/Caddyfile) and replace `soar.example.com` with your domain name.
4. Start Caddy:
   ```bash
   caddy run --config deploy/Caddyfile
   ```
5. Point your remote Splunk Webhook Alert Action to:
   ```text
   https://soar.example.com/webhook/<your-token>
   ```

---

## Option 2: Cloudflare Tunnel (`cloudflared`) — No Open Firewall Ports Needed

If your AegisTriage machine is behind a home router or corporate NAT without a public IP, **Cloudflare Tunnel** creates an outbound encrypted tunnel with zero port-forwarding:

1. Keep `WEBHOOK_HOST=127.0.0.1` and `WEBHOOK_PORT=8080` in `.env`.
2. Install `cloudflared` and authenticate (`cloudflared tunnel login`).
3. Run a tunnel pointing to your local webhook receiver:
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8080
   ```
4. Use the generated `https://*.trycloudflare.com/webhook/<your-token>` (or your custom Cloudflare hostname) in Splunk or your remote script.
