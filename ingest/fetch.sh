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
