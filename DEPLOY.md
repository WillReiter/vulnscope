# Deploying the demo

The demo runs on the Windows PC that already serves Ollama: Postgres, the API (with its one-page
UI) and Phoenix for traces run in Docker Desktop, and Tailscale Funnel gives the API a public
HTTPS address. It costs nothing, and it is up only while the PC is on and awake.

```
phone ──https──▶ Tailscale Funnel ──▶ api :8000 ──▶ db (Postgres + pgvector)
                 (on the PC)             │  └────▶ Ollama qwen3:8b (Windows, :11434)
                                         └──OTLP──▶ phoenix :6006 (traces, PC only)
```

Commands below are PowerShell on the PC unless marked as the Mac.

## Once

1. **Install** Docker Desktop (WSL 2 backend), Git and Tailscale; sign in to Tailscale. Ollama
   with `qwen3:8b` is already there.
2. **Clone the repo.** It's private, so the PC needs an SSH key added to GitHub, or `gh auth
   login`:
   ```powershell
   git clone git@github.com:WillReiter/vulnscope.git
   cd vulnscope
   ```
3. **Copy the database over** (about 1 GB). Re-embedding from scratch would take hours, so the
   PC gets a dump of the Mac's database instead. On the Mac:
   ```sh
   make db-dump                                  # data/vulnscope.dump
   cd data && python3 -m http.server 8001        # Ctrl-C once the PC has it
   ```
   On the PC, with the Mac's LAN address:
   ```powershell
   mkdir data
   curl.exe -o data\vulnscope.dump http://<mac-ip>:8001/vulnscope.dump
   docker compose up -d --wait db
   docker compose cp data\vulnscope.dump db:/tmp/vulnscope.dump
   docker compose exec db pg_restore -U vulnscope -d vulnscope --clean --if-exists --no-owner /tmp/vulnscope.dump
   docker compose exec db rm /tmp/vulnscope.dump
   ```
4. **Start the demo**:
   ```powershell
   docker compose --profile demo up -d --build
   curl.exe localhost:8000/health                # {"ok":true,"chunks":43091}
   ```
   Then open http://localhost:8000 and ask one of the example questions.
5. **Publish it**:
   ```powershell
   tailscale funnel --bg 8000
   ```
   The first time, it prints a link to turn on HTTPS and Funnel for the tailnet. It then prints
   the public address, `https://<pc-name>.<tailnet>.ts.net`. Open it on a phone with Wi-Fi off,
   so the request comes from outside the tailnet.
6. **Keep the PC awake** while the demo should be up (Settings → Power → Sleep: never, or as
   long as needed).

## Day to day

- **Traces:** http://localhost:6006 on the PC, project `vulnscope`. Each question is one trace:
  retrieval (the advisories and their scores), the version check, and generation (prompt,
  answer, tokens, time).
- **Update after a merge:** `git pull`, then `docker compose --profile demo up -d --build`.
- **Take it offline:** `tailscale funnel reset`. The containers can keep running; they're bound to
  localhost, so nothing else reaches them.
- **Logs:** `docker compose logs -f api`.

## Limits

Set in `docker-compose.yml` (`api` service) and enforced by `api/limits.py`:

| variable | value | what it stops |
|---|---|---|
| `MAX_CONCURRENT`, `MAX_WAITING` | 1, 4 | more than one question on the GPU at once; a sixth caller gets 503 |
| `RATE_PER_MINUTE`, `RATE_PER_DAY` | 3, 30 | one visitor taking every turn (429) |
| `MAX_K` | 10 | huge prompts through the API's `k` |
| `DAILY_TOKEN_CAP` | 500,000 | the spend cap; counts only with `llm_provider: anthropic` |

Counts are in memory, so a restart resets them. The per-visitor rate uses the last
`X-Forwarded-For` entry, which Funnel's proxy should add; if it doesn't, every visitor shares one
count, which is stricter, not looser.

The CI gate's eval runs (on the Mac) use the same Ollama, so a demo question during a gate run
waits its turn on the GPU, and the gate takes a little longer.
