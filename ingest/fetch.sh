#!/usr/bin/env bash
# Download the raw advisory data into data/ (gitignored). Rerun to refresh the snapshot.
set -euo pipefail
cd "$(dirname "$0")/.."

# GHSA: only the reviewed advisories. A tarball avoids needing a recent git for sparse checkout.
rm -rf data/advisory-database && mkdir -p data/advisory-database data/osv
curl -sSfL https://codeload.github.com/github/advisory-database/tar.gz/refs/heads/main \
  | tar -xz -C data/advisory-database --strip-components=1 \
      'advisory-database-main/advisories/github-reviewed'

# OSV bulk exports, npm and PyPI only.
for eco in npm PyPI; do
  curl -sSfL -o "data/osv/$eco.zip" "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip"
done

echo "GHSA reviewed: $(find data/advisory-database/advisories -name '*.json' | wc -l | tr -d ' ') files"
ls -lh data/osv

# Exploitation signals for the triage agent (Phase 4): CISA KEV and FIRST EPSS.
mkdir -p data/threat
curl -sSfL -o data/threat/kev.json \
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -sSfL -o data/threat/epss.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
ls -lh data/threat
