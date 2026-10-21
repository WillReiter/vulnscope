#!/bin/bash
# Unattended baseline run: the judge set, then the calibration sheet, then the auto set.
#
#   make overnight   (runs: nohup evals/overnight.sh > results/overnight-<stamp>.log 2>&1 &)
#   make overnight CONFIG=configs/hybrid.yaml   for a Phase 3 variant (default: the baseline)
#   OLLAMA_URL=http://<host>:11434 make overnight ...   to generate and judge on another machine
#
# Survives the terminal or Claude session closing (nohup), keeps the Mac awake (caffeinate), starts
# Ollama if it isn't running, and resumes the run after a crash, up to MAX_ATTEMPTS times per stage.
# Everything is logged with timestamps; `tail -f` the log to watch.
set -u
cd "$(dirname "$0")/.."
export PATH="/usr/bin:/opt/homebrew/bin:$PATH"  # the git and brew in /usr/local are broken here

OLLAMA=/opt/homebrew/opt/ollama/bin/ollama
MAX_ATTEMPTS=5
CONFIG="${CONFIG:-configs/baseline.yaml}"
NAME="$(basename "$CONFIG" .yaml)"
RUN_ID="$(date -u +%F)-$(git rev-parse --short HEAD)"  # the same ID evals/run.py would choose
[ "$NAME" != baseline ] && RUN_ID="$RUN_ID-$NAME"

log() { echo "[$(date '+%F %T')] $*"; }

OLLAMA_URL="${OLLAMA_URL:-http://localhost:11434}"  # set it to generate on another machine

ensure_ollama() {
  curl -sf "$OLLAMA_URL/api/version" > /dev/null && return
  case "$OLLAMA_URL" in
    *localhost*|*127.0.0.1*) ;;
    *) log "Ollama at $OLLAMA_URL isn't responding; start it on that machine"; return ;;
  esac
  log "Ollama not running; starting it"
  OLLAMA_FLASH_ATTENTION=1 OLLAMA_KV_CACHE_TYPE=q8_0 nohup "$OLLAMA" serve \
    >> results/ollama.log 2>&1 &
  for _ in $(seq 30); do curl -sf "$OLLAMA_URL/api/version" > /dev/null && return; sleep 2; done
  log "Ollama didn't come up"
}

stage() {  # stage <name> <run.py args...>; resumes the same run ID after a crash
  local name=$1; shift
  for attempt in $(seq "$MAX_ATTEMPTS"); do
    ensure_ollama
    log "$name: attempt $attempt"
    if uv run python -m evals.run --config "$CONFIG" --resume "$RUN_ID" "$@"; then
      log "$name: done"
      return 0
    fi
    log "$name: exited with an error; resuming in 60 s"
    sleep 60
  done
  log "$name: gave up after $MAX_ATTEMPTS attempts"
  return 1
}

log "run $RUN_ID starting; generating on $OLLAMA_URL"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  log "warning: uncommitted changes; results won't match commit $RUN_ID exactly"
fi

# -i: no idle sleep, -s: no system sleep while on AC power. Closing the lid can still sleep a laptop.
caffeinate -is -w $$ &

# Only the baseline gets a calibration sheet; experiments reuse the calibrated judge.
stage "judge set" --sets judge \
  && [ "$NAME" = baseline ] \
  && uv run python -m evals.calibrate sample "$RUN_ID" \
  && log "calibration sheet: evals/calibration/$RUN_ID.jsonl"

# --resume skips the judge items already done, so the final summary covers both sets.
stage "full baseline" --sets judge,auto
log "finished; summary in results/$RUN_ID.md"
