# The Dram Room

**A free, self-hosted whiskey app for your phone.** Snap a whisky label, a bottle or a bar menu and The Dram Room gives you a score predicted for *your* taste, a flavor profile (peat, smoke, sherry, fruit and more), how to drink it, critic scores and a community rating. It keeps your tasting log, your home bar, a wishlist and smoker sessions, shows which styles, regions, distilleries and flavors you like best, and awards achievements as you go. Scotch, bourbon, rye, Irish and Japanese whisky all work.

It costs nothing to run: it lives on Cloudflare's free tier and uses free APIs (Cloudflare's own AI to read labels and build flavor profiles, and Wine-Searcher critic scores and community ratings through Apify's free plan). The one paid extra is optional: "Go deeper" research uses your own Anthropic key. Your data stays in your own account. Setup is guided: open the folder in an AI coding assistant and say "set this app up for me".

| Bottle card | Flavor and how to drink it | Your whiskey log | What moves your score |
|---|---|---|---|
| ![Bottle card with a predicted score](docs/card.png) | ![Flavor profile and serving advice](docs/card-flavor.png) | ![Tasting log](docs/list.png) | ![Flavor breakdown of your ratings](docs/taste.png) |

| Home bar | Achievements |
|---|---|
| ![Home bar](docs/bar.png) | ![Achievements](docs/achievements.png) |

*Screenshots use made-up sample data.*

## How it's built

It is a single Cloudflare Worker: one `worker.js` file, a D1 database for your log, an R2 bucket for photos and backups, and Workers AI (Cloudflare's own AI, with a free daily allowance) for reading labels and writing the cards. It is locked to one person with Cloudflare Access.

## What's in here

| File | What it is |
|---|---|
| `worker.js` | The whole app |
| `schema.sql` | Creates the database tables |
| `wrangler.toml.example` | Settings template for deploying with Wrangler |
| `SETUP.md` | Step-by-step setup, for you or an AI assistant |
| `setup.mjs` | Setup helper: creates everything, checks keys, shows status |
| `AGENTS.md`, `CLAUDE.md` | Point AI assistants to SETUP.md |
| `docs/` | Screenshots and the social preview image |
| `.gitignore` | Keeps your filled-in `wrangler.toml` and profile out of git |
| `profile.example.json` | Example taste profile |

## Set it up

The easy way: open this folder in an AI coding assistant (Claude Code, Cursor, Copilot and similar) and say **"set this app up for me"**. It follows [SETUP.md](SETUP.md), runs the commands, and tells you where to click. Plan on about 20 minutes.

Doing it yourself: you need a free Cloudflare account and Node.js 18+. Follow the steps in [SETUP.md](SETUP.md). The `setup.mjs` helper creates the database and bucket, fills in `wrangler.toml`, checks each API key before saving it, and `node setup.mjs status` shows what's left.

Open the app's address on your phone and use "Add to Home Screen" to install it like an app.

## Settings

| Name | What it does |
|---|---|
| `ACCESS_TEAM` | Your Cloudflare Access team domain, e.g. `yourteam.cloudflareaccess.com` |
| `ACCESS_AUD` | The "Application Audience (AUD) tag" of the Access app you put in front of this worker |
| `ALLOWED_EMAIL` | The email address allowed in (yours); comma separated for more than one person |
| `PROFILE` | Your taste profile as one line of JSON, see `profile.example.json` |
| `IMG_HOSTS` | Optional extra image hosts the app may show, comma separated |
| `CHAT_COPY` | Optional. 1 to keep a JSON copy of your list in storage each night (for outside tools) |
| `ANTHROPIC_API_KEY` (secret) | Optional. Turns on "Go deeper": Claude researches the bottle on the web |
| `APIFY_TOKEN` (secret) | Optional. Turns on critic score lookups and the community score (see "Apify" below) |
| `DEV_OPEN` | For local testing only. 1 skips the login lock, but only on `localhost`. Leave it unset when deployed |

## Taste profile

`PROFILE` tells the app what you like so cards and predictions fit you. All fields are optional:

- `name`: what the app calls you
- `average`: your usual rating (1 to 5)
- `loved`: the rating that means you loved it (default 3.8)
- `taste` / `avoid`: a sentence or two in plain words
- `avoid_words`: words the card writer should never use, separated by `|`
- `display_only`: styles to show but never recommend
- `misses`: styles or countries you've learned you don't like, e.g. `[{"style": "Canadian blend", "label": "Canadian blends"}]`; predictions for these drop a little

## Apify

Critic scores and the community score (what Wine-Searcher users rate a bottle) come from the Wine-Searcher scraper on Apify (`s-r/wine-searcher-scraper`). It works on Apify's free plan and costs about half a cent per lookup, charged to your Apify account. Each bottle is looked up once and then remembered. Everything else works without Apify.

## Devices

Tested on Android (Chrome). Should work on iPhone and desktop browsers, but those haven't been tested.

## Your data

Everything lives in your own Cloudflare account. Every Sunday the nightly job saves a full backup of the database into the bucket under `backups/`, keeping the newest 12.

## At a glance

![The Dram Room on a phone: bottle card, flavor profile, whiskey log and what moves your score](docs/phone-strip.png)

## License

MIT, see `LICENSE`.
