<p align="center">
  <img src="logo.svg" alt="HoneyBell logo" width="110">
</p>

<h1 align="center">HoneyBell</h1>

<p align="center"><b>Touch the honey, hear the bell.</b></p>

<p align="center">
  Hide tempting baits for attackers to find. The moment someone touches one,<br>
  you get a Telegram alert that says <i>who</i>, <i>from where</i>, and <i>how dangerous</i>.
</p>

<p align="center">
  <a href="https://besh0x79.github.io/honeybell/"><b>Live demo</b></a>
</p>

<p align="center">
  <img src="docs/screenshots/landing-demo.png" alt="HoneyBell landing page with the interactive demo" width="92%">
</p>

---

## What it does

A honeytoken is a decoy that no legitimate user has any reason to touch, so **any touch is a signal**. HoneyBell lets you create decoys, place them where an intruder would look, and tells you the instant one is used.

- **Instant alerts** on Telegram, with a cooldown so a noisy scanner does not flood your phone.
- **Live dashboard** that updates in real time and rings a bell when a hit arrives.
- **IP intelligence** for every hit: city, network provider, and whether the address is a datacenter, a VPN or a mobile line.
- **Threat score** from 0 to 100, with the reasons behind it.
- **Attacker profiles** that group hits by IP and alert you when the same IP touches several different baits.
- **World map** of where hits come from.
- **Six kinds of bait**, listed below.

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Dashboard with live feed and charts" width="92%">
</p>

## Screenshots

<p align="center">
  <img src="docs/screenshots/telegram-alert.png" alt="A Telegram alert" width="31%">
  <img src="docs/screenshots/map.png" alt="Map of hits" width="31%">
  <img src="docs/screenshots/attackers.png" alt="Attacker profiles with timeline" width="31%">
</p>
<p align="center">
  <img src="docs/screenshots/tokens.png" alt="Managing baits" width="48%">
  <img src="docs/screenshots/settings.png" alt="Settings with Telegram connected" width="48%">
</p>

## Bait types

| Bait | How it works | When it rings |
|---|---|---|
| **Web link** | A unique URL | Whenever someone opens it |
| **Tracking pixel** | A 1x1 image URL | Whenever a page or mail client loads it |
| **Clone detector** | A small JS snippet for your site | When your site is served from a domain that is not yours (phishing kits copy pages) |
| **Word document** | A `.docx` with a linked picture, built in your browser | When it is opened in Word and **Enable Editing** is pressed |
| **PDF document** | A `.pdf` whose open action points at the link, built in your browser | Only if the reader allows the link (Adobe Reader asks first) |
| **Fake `.env` file** | Serves a realistic fake `.env`, plus a fake API URL inside it | Stage 1: the file is fetched. Stage 2: someone **uses** the fake credentials |

The `.env` bait is rated in two stages on purpose. A scanner fetching `/.env` is routine (Medium). Someone calling the API URL they found inside it is a real attacker acting on stolen data (High).

## How it works

```mermaid
flowchart LR
  A[Attacker touches a bait] --> B[Edge Function: trigger]
  B --> C[(Postgres)]
  B --> D[IP lookup + threat score]
  D --> C
  B --> E[Telegram alert]
  C -- Realtime --> F[Dashboard on GitHub Pages]
```

- **Frontend:** one static `index.html` (HTML, CSS and vanilla JavaScript) hosted on GitHub Pages. No build step.
- **Backend:** Supabase. Postgres with Row Level Security, Auth, Realtime, `pg_cron`, and two Edge Functions.
- **`trigger`** records each hit, enriches it, scores it, and sends the alert.
- **`telegram-webhook`** links a Telegram chat to an account when you press *Connect Telegram*.

### Threat score

| Signal | Effect |
|---|---|
| Any touch on a bait | starts at 30 |
| No User-Agent | +20 |
| Script or scanner User-Agent | +40 (+15 for a `.env` fetch, where scanners are expected) |
| Datacenter or hosting IP | +25 |
| VPN, proxy or Tor | +20 |
| Mobile carrier network | -10 |
| Automatic link preview (Slack, WhatsApp, Outlook) | fixed at 5 |
| Clone detected | starts at 75 |
| `.env` fetched / fake credentials used | starts at 45 / 85 |

The dashboard shows **High** from 60, **Medium** from 30 to 59, and **Low** below 30.

## Run your own

You need a free [Supabase](https://supabase.com) account, a Telegram account, and Node.js.

### 1. Supabase project
1. Create a project.
2. Open **SQL Editor**, paste [`sql/schema.sql`](sql/schema.sql), and run it. It creates the tables, security policies, functions and schedules.
3. To exempt your own account from automatic cleanup, run (with your email):
   ```sql
   update public.activity set keep = true
   where user_id = (select id from auth.users where email = 'YOUR_EMAIL');
   ```

### 2. Telegram bot
1. Talk to **@BotFather**, send `/newbot`, and keep the **bot token** private.
2. Note the bot's username.

### 3. Edge Functions
```bash
npx supabase login
npx supabase link --project-ref <your-project-ref>

npx supabase secrets set TELEGRAM_BOT_TOKEN=<bot-token>
npx supabase secrets set TELEGRAM_WEBHOOK_SECRET=<a-long-random-string>

npx supabase functions deploy trigger --no-verify-jwt
npx supabase functions deploy telegram-webhook --no-verify-jwt
```
`--no-verify-jwt` is required: the people who touch a bait are not signed in.

Then tell Telegram where to send messages:
```bash
curl "https://api.telegram.org/bot<bot-token>/setWebhook" \
  -d "url=https://<your-project-ref>.supabase.co/functions/v1/telegram-webhook" \
  -d "secret_token=<the-same-random-string>"
```

### 4. Configure the site
At the top of the script in `index.html`, set:
```js
const SUPABASE_URL = "https://<your-project-ref>.supabase.co";
const SUPABASE_KEY = "<your publishable (anon) key>";
const BOT_USERNAME = "<your bot username, no @>";
const TURNSTILE_SITE_KEY = ""; // optional, see below
```
The publishable key is designed to be public. Never put the `service_role` / secret key in the site.

### 5. Auth settings (Supabase dashboard)
- **URL Configuration:** set the Site URL and Redirect URLs to your GitHub Pages address (and `http://localhost:3000` for local testing).
- **Allow anonymous sign-ins** if you want the guest button.
- **CAPTCHA (recommended before you share the link):** create a free Cloudflare Turnstile widget, put its **site key** in `TURNSTILE_SITE_KEY`, deploy, confirm the widget appears on the sign-in page, and only then enable CAPTCHA in *Authentication > Attack Protection* with the **secret key**. Doing it in the other order locks everyone out.

### 6. Publish
Push to GitHub, then **Settings > Pages > Deploy from a branch > `main` / root**. To test locally: `npx serve .`

## Free-tier limits

HoneyBell is designed to stay inside the free database (500 MB), so accounts are temporary and everything is capped:

| Limit | Value |
|---|---|
| Unused account | deleted after 24 hours |
| Any account | deleted after 14 days |
| Accounts kept | the 150 most recently used |
| Baits per account | 10 |
| Hits kept per account | latest 300 (and nothing older than 30 days) |
| Recording rate | 30 per minute per bait, 200 per hour per account |
| Emergency brake | recording pauses at 400 MB and resumes below 380 MB |

These numbers are in [`sql/schema.sql`](sql/schema.sql) if you want different ones. A guest account has no password, so it cannot sign back in. Signing out of a normal account does **not** delete it; *Delete my account* in Settings does.

## Security notes

- Row Level Security is on for every table. Users can read only their own baits and hits.
- Browsers can never insert a hit. Only the `trigger` function (using the service role, server-side) writes them.
- Secrets live in Supabase Secrets, never in the repository.
- The Telegram webhook rejects any request without the secret header, and link codes are random, expire after 10 minutes, and work once.
- Bait keys are 128-bit random values.

## Limitations (please read)

- **Word and PDF baits are unreliable by nature.** Word blocks external content in Protected View until *Enable Editing* is pressed. Browsers and most phone viewers ignore the PDF action, and Adobe Reader shows a prompt. Test on the readers you care about.
- **A hit only proves that something loaded the link**, not who a person is. Shared networks (offices, mobile carriers) can make several people look like one IP.
- **Clone detector:** the IP it records belongs to the *visitor* of the fake site, who is usually a victim. The valuable part is the fake domain's name. A careful attacker can remove the snippet from their copy.
- **The fake `.env` only appears at `/.env` on your own domain if your host can proxy or rewrite requests** (Netlify, Vercel, Nginx and similar). GitHub Pages cannot. You can also download the file and plant it somewhere.
- **IP lookups use the free tier of [ip-api.com](https://ip-api.com)**, which is for non-commercial use and rate limited. Replace it before any commercial use.
- Alerts go to Telegram only.

## Responsible use and privacy

Place baits only on systems and accounts you own or are authorized to monitor. HoneyBell stores IP addresses and User-Agent strings of whoever touches a bait, so tell your users what you collect and for how long, and follow the privacy rules that apply to you.

## Project structure

```
.
├── index.html                      # the whole frontend
├── logo.svg, favicon.svg
├── sql/
│   └── schema.sql                  # tables, RLS, functions, schedules
├── supabase/functions/
│   ├── trigger/                    # records, enriches, scores, alerts
│   └── telegram-webhook/           # links a Telegram chat to an account
└── docs/screenshots/
```

## License

Add the license you prefer (for example MIT) as a `LICENSE` file.
