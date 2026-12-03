#!/usr/bin/env bash
# Downloads PhishVN v3.1.1 (Mendeley Data, DOI 10.17632/b97hxbxtpd, CC BY 4.0) into eval/datasets/raw/phishvn.
set -euo pipefail
cd "$(dirname "$0")/datasets"
mkdir -p raw && cd raw
curl -fL -o PhishVN_v3.1.1_open.zip \
  https://data.mendeley.com/public-files/datasets/b97hxbxtpd/files/141143a0-ba1b-4745-bc88-3b136434506f/file_downloaded
unzip -o -q PhishVN_v3.1.1_open.zip -d phishvn
echo "ok: $(wc -l < phishvn/data/dataset_url.csv) rows"
