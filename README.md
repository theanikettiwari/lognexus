# LOG NEXUS — Centralized Log Collection, Query & Visualization Platform

B.Tech CSE · Group 34 · Shambhunath Institute of Engineering & Technology, Prayagraj (2026–27)

```
Windows/Linux endpoints ─▶ Python agent ─▶ FastAPI server ─▶ SQLite/PostgreSQL ─▶ React dashboard
   (logs)               (collect+normalize)  (validate)       (store)    (search/query)
                                                   └──▶ optional forwarding to XCM / XSIAM
```

| Folder | What it is | Slide |
|---|---|---|
| `agent/` | Endpoint agent (Python, **no dependencies**). Reads Windows Event Log (via PowerShell) and Linux syslog/auth/app log files, normalizes to the common schema, sends batches over REST. | 4, 5, 7 |
| `backend/` | FastAPI server: `/api/ingest` (API-key protected, validated), search, stats, sources, read-only SQL query, **login + roles**, **alert rules & alerts**. SQLite locally; PostgreSQL when `DATABASE_URL` is set. Optional XSIAM forwarder. | 4, 6, 9 |
| `frontend/` | React + Vite + Tailwind dashboard: Login, Dashboard with latest stored logs, Integrated Sources, Log Explorer, Event Details, **Alerts**, Query (admin). | 8 |
| `tests/` | Unit tests for normalizers, storage, search, and SQL-query safety. | – |

## Login and roles (new)
| Account | Password | Can do |
|---|---|---|
| `admin` | `admin123` | everything: SQL Query page, acknowledge alerts, create/disable/delete alert rules |
| `viewer` | `viewer123` | view dashboard, logs, sources, alerts (read-only; no Query page) |

Set your own passwords **before first start** (they are only created when the users table is empty):
`LOGNEXUS_ADMIN_PASSWORD`, `LOGNEXUS_VIEWER_PASSWORD`. Passwords are stored as salted PBKDF2-SHA256 hashes, sessions use HMAC-signed tokens that expire after 8 hours (`LOGNEXUS_SECRET`, `LOGNEXUS_TOKEN_TTL`), and 5 wrong passwords lock that username for 5 minutes.
To reset the accounts, stop the server and delete `backend/lognexus.db` (this also deletes all logs).

Visitors can create accounts from the sign-in screen. Self-registered accounts are always `viewer` (read-only); only the seeded administrator has admin access. Usernames must be 3–32 characters using letters, numbers, `.`, `_`, or `-`; passwords must be 12–200 characters. New accounts are signed in immediately after registration. Signup is limited to five attempts per client IP per hour in each running server process and can be disabled with `LOGNEXUS_ALLOW_SIGNUP=false`. Use a username not already present (including the seeded `admin` and `viewer` accounts).

## Connect multiple devices
1. Sign in, open **Integrated Sources**, and register one device for each computer.
2. Copy the generated config. The API key is shown once; store the config privately and do not share it.
3. Ensure `server_url` in the config uses an address reachable from the device (not `localhost` for another computer). Save it as a separate JSON file under `agent/` and run:
   `python agent.py --config your-device-config.json`
4. Repeat with a new registered device/config on each computer. Each device key is tied to the signed-in account; viewers see only their own devices and logs. Admins can view all accounts' devices and logs. Revoking a device stops future ingestion but retains its stored logs.

For another computer to connect, `server_url` must be reachable from that computer. A server bound to `127.0.0.1` accepts connections only from its own machine; use an accessible network address and configure the firewall for a trusted LAN. HTTP does not encrypt device keys or log data, so use HTTPS before sending data over an untrusted network.

## Alerts (new)
A rule says: *"N events matching X on the same host within T seconds"* -> create an alert. Default rules: brute-force logins (5 in 60 s), any CRITICAL event, error burst (10 errors in 5 min). Rules are checked every time new logs arrive. Admins can add rules from the **Alerts** page.

**Live demo for the teacher (30 seconds):**
1. Log in as `admin`, open the Alerts tab (note the count).
2. In a terminal: `cd agent` then `python agent.py --attack`  (simulates 8 failed SSH logins on `demo-linux-01`)
3. Within about 10 seconds a red badge appears on the Alerts tab and the Dashboard shows an "open alert" banner. Click the alert -> "View first event" -> "Show other events around this time".
4. Click **Acknowledge**. Log in as `viewer` in a private window to show the read-only role.

## Common event schema (slide 5)
`event_id, timestamp (UTC ISO-8601), hostname, operating_system, source_type, severity, application, message, metadata`
Severity is one of `DEBUG, INFO, WARNING, ERROR, CRITICAL`. `event_id` is deterministic, so a re-sent record is de-duplicated by the server.

## Quick start

**1. Backend** (Python 3.10+)
```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export LOGNEXUS_API_KEY=my-secret-key                    # Windows: set LOGNEXUS_API_KEY=my-secret-key
uvicorn app.main:app --port 8000
```
API docs: http://localhost:8000/docs

**2. Frontend**
```bash
cd frontend
npm install
npm run dev            # http://localhost:5173  (proxies /api to :8000)
```
For single-port deployment run `npm run build`; the backend then serves `frontend/dist` at http://localhost:8000.

For a local presentation, bind the backend to `127.0.0.1` so it is reachable only from this computer:
```bash
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open http://localhost:8000 after building the frontend. The SQLite database at `backend/lognexus.db` keeps collected and demo events across restarts; back it up before replacing or deleting it.

For agents on another computer on the same trusted LAN, stop the loopback server and run the VS Code task **Run LOG NEXUS on trusted LAN**. Open the dashboard using the server computer's private LAN IPv4 address (for example `http://192.168.1.20:8001`), allow inbound TCP 8001 only on the private network if Windows Firewall prompts, and use that same address in each device config. Do not expose this HTTP server directly to the public internet.

**3. Data — pick one**
```bash
cd agent
python agent.py --demo --server http://localhost:8000 --api-key my-secret-key   # 300 synthetic events, 3 fake hosts (great for the demo/viva)
python agent.py --config config.json --from-start                               # real logs from this machine
```
For a local agent, copy `agent/config.example.json` to `agent/config.json` and fill in the values. For a hosted agent, download the per-device config from **Integrated Sources** instead; never commit that file.
Linux: reading `/var/log/syslog` / `auth.log` may need `sudo` or membership of the `adm` group.
Windows: `System` and `Application` work normally; add `"Security"` to `windows_logs` and run as Administrator.

**4. Tests**
```bash
python -m unittest discover -s tests -v
```

## Free hosted deployment

The deployment uses a **private GitHub repository**, Vercel for the static React app, Render for FastAPI, and Supabase PostgreSQL for durable log storage. SQLite remains the local-development default. The hosted database starts empty; local SQLite/demo logs are not uploaded automatically.

### Free-tier tradeoffs

- Render's free web service sleeps after 15 minutes without inbound traffic and can take about a minute to wake. Its filesystem is temporary, so hosted SQLite would lose data. One continuously used service is within the stated 750 free instance hours/month, but leaves little room for other free Render services.
- Render may suspend a free service that initiates unusually high public-network traffic, including database calls. Keep ingestion modest and watch Render's usage; a busy log stream can exceed hobby-tier assumptions.
- Supabase Free supplies a persistent PostgreSQL database (currently 500 MB and 5 GB egress) and pauses projects after a week without activity. It has no automatic backups on the free tier. Keep an independent backup and monitor database size/egress; this is for a small personal/hobby deployment, not a production availability guarantee.
- Vercel Hobby is free for personal projects. The app's API traffic goes directly to Render, not through Vercel. When using the app from a Vercel preview URL, add that exact origin to `LOGNEXUS_CORS` on Render.
- Agents send periodic heartbeats, so active devices keep the backend and database in use. If no one uses the site/devices for a week, Supabase may pause the project; resume it in Supabase before expecting ingestion.
- Public signup has a lightweight in-memory IP limit, not email verification or a distributed anti-abuse service. It resets when Render restarts. Do not treat this hobby setup as production identity management.

### Setup

1. Install Git if it is not already available, initialize a repository in this project folder, and push it to a **private** GitHub repository. The root `.gitignore` excludes the SQLite database, virtual environments, generated device configs, `.env` files, and build output. Do not force-add ignored files.
2. Create a Supabase project. In **Connect**, choose the **Session pooler** connection string (the direct connection may require IPv6); use the URI as Render's `DATABASE_URL`. Keep the password private.
3. In Render, create a Blueprint from the private GitHub repository and select `render.yaml`. Supply `DATABASE_URL` and a temporary `LOGNEXUS_CORS` value when prompted. Render generates the signing secret, legacy ingest key, and initial admin/viewer passwords. Record those passwords securely from the Render environment settings; they are used only when the database is first initialized.
4. In Vercel, import the same GitHub repository and set **Root Directory** to `frontend`. Add the two public build variables below, replacing the host with the Render service URL:

   ```text
   VITE_API_BASE_URL=https://your-api-service.onrender.com
   VITE_AGENT_SERVER_URL=https://your-api-service.onrender.com
   ```

   Deploy the frontend. `VITE_*` values are public build-time settings; never put passwords or API secrets in them.
5. Copy the production Vercel URL (for example `https://your-project.vercel.app`) into Render's `LOGNEXUS_CORS` variable. Include any custom domain as a comma-separated origin, save, and redeploy the API.
6. Open the Vercel URL, sign in with `admin` and the generated `LOGNEXUS_ADMIN_PASSWORD`, then create devices under **Integrated Sources**. Download each device config and run the agent with that config on its computer. The config's `server_url` should be the HTTPS Render API URL.
7. Verify `https://your-api-service.onrender.com/api/health`, then sign in and confirm a device heartbeat appears in **Integrated Sources**. The first request after Render sleeps may take about a minute.

Set `LOGNEXUS_ALLOW_SIGNUP=false` on Render if registration should be closed. Set `LOGNEXUS_CORS` to the exact browser origin(s); CORS is not authentication. Never commit secrets, local databases, or downloaded device configs. The free hosted database is separate from local `backend/lognexus.db`; this setup does not migrate that file.

For local development, create a frontend `.env.local` from `frontend/.env.example` only when connecting to a non-local API. The Vite development server otherwise uses relative `/api` requests through its existing proxy.

## Optional: forward to XCM / XSIAM (slide 3)
Set before starting the server: `XSIAM_URL` (HTTP collector endpoint), `XSIAM_API_KEY`, `XSIAM_MIN_SEVERITY` (default `ERROR`). Events at or above that severity are posted as newline-delimited JSON in the background. Failures are logged and never block ingestion. *This is written against a generic HTTP collector; adjust the payload/headers in `backend/app/forwarder.py` to match your XSIAM tenant.*

## Security notes
- Dashboard and API calls need a login (see above); the Query endpoint is admin-only.
- Public signup is enabled by default and accounts are viewer-only; there is no email verification or password reset. The per-process signup limit is a basic abuse guard, not a substitute for production rate limiting.
- Registered devices use their own `X-API-Key`; the legacy shared `LOGNEXUS_API_KEY` still accepts old agents and assigns their logs to `admin`. **Change the legacy default key** (`dev-key-change-me`).
- The Query page only runs a read-only `SELECT`/`WITH` statement with a 5 s timeout and a 500-row cap. SQLite uses a read-only connection and authorizer; hosted PostgreSQL uses a read-only transaction and statement timeout.
- Still a prototype: traffic is plain HTTP (put it behind HTTPS before real use), the agent uses one shared API key rather than a key per agent, and tokens live in the browser's local storage.

## Mapping to "Future enhancements" (slide 9) — ideas to extend
Per-agent tokens/mTLS · e-mail/Telegram notification for alerts · user management page · saved searches · managed backups/retention · anomaly detection on the hourly counts (`/api/stats` timeline already provides them).

## Troubleshooting
- Dashboard shows "Is the LOG NEXUS server running?" → start the backend on port 8000.
- Agent prints `server rejected batch (HTTP 401)` → API key mismatch between agent and server.
- Agent prints `server unreachable` → events are buffered (up to 5000) and retried automatically.
