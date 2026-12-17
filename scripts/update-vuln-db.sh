#!/usr/bin/env bash
# Download OSV vulnerability data into data/vuln-db/osv. Run on a schedule.
# This step has network access and never sees a submission. Scans have the reverse.
set -euo pipefail
cd "$(dirname "$0")/.."
root=data/vuln-db/osv/osv-scalibr # layout osv-scanner 2.x expects
for eco in npm PyPI Go crates.io Maven RubyGems Packagist NuGet Pub Hex; do
  mkdir -p "$root/$eco"
  # Replace only after a full, valid download, so a failure keeps the old data.
  curl -fsSL --retry 3 -o "$root/$eco/all.zip.new" "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip"
  unzip -tqq "$root/$eco/all.zip.new"
  mv "$root/$eco/all.zip.new" "$root/$eco/all.zip"
  echo "updated $eco"
done
date -u +%Y-%m-%dT%H:%M:%SZ > data/vuln-db/updated-at
