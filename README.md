# SentinelAC — Forensic Anti-Cheat Platform (GitHub Pages + Cloudflare Workers)

Full-stack screenshare anti-cheat web platform with a **Cloudflare Workers + D1** backend (zero Discord webhooks), **6-digit PIN session authentication**, **live incremental scan streaming**, **custom YARA / memory string / Amcache hash / MFT rules**, and a **GitHub Pages** frontend.

## Project Structure

- `worker/` — Cloudflare Workers TypeScript API + D1 SQLite schema (`schema.sql`, `wrangler.jsonc`, `src/index.ts`)
- `site/` — Static multi-page website ready for GitHub Pages (`index.html`, `scan.html`, `dashboard.html`, `docs.html`, `tools.html`, `changelogs.html`)
- `scanner-client/WorkerApiClient.cs` — Drop-in C# client to replace `DiscordWebhookClient.cs` in your Windows scanner
- `.github/workflows/` — Auto-deploy workflows for GitHub Pages and Cloudflare Workers

## Quick Setup

### 1. Deploy the Cloudflare Workers Backend

```bash
cd worker
npm install

# 1. Create the D1 database and paste the returned database_id into worker/wrangler.jsonc
npx wrangler d1 create sentinel-ac-db

# 2. Apply the SQL schema to D1
npx wrangler d1 execute sentinel-ac-db --remote --file=./schema.sql

# 3. Set your Staff Dashboard secret token (never hardcode in source)
npx wrangler secret put ADMIN_TOKEN

# 4. Deploy the Worker
npx wrangler deploy
```

### 2. Deploy the Website on GitHub Pages

1. Push this repository to GitHub (`main` branch).
2. In GitHub **Settings -> Pages**, set Source to **GitHub Actions**.
3. (Optional) Edit `site/js/config.js` and set `DEFAULT_API_BASE` to your `https://sentinel-ac-api.<subdomain>.workers.dev` URL, or enter it directly in `dashboard.html` -> **Worker Connection**.

### 3. Connect Your C# Scanner (No More Discord Webhooks)

Drop `scanner-client/WorkerApiClient.cs` into your scanner project and replace `DiscordWebhookClient`:

1. Call `VerifyPinAsync(pin)` when the player enters the 6-digit PIN from your Staff Dashboard.
2. Call `SendProgressAsync(ctx, percent, status, partialFindings)` as modules complete for live web updates.
3. Call `UploadCompleteReportAsync(ctx, report)` at scan end to persist everything in Cloudflare D1.
