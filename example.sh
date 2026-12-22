#!/usr/bin/env bash
set -eou pipefail

hermetic --no-network -- python -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:9/")'
