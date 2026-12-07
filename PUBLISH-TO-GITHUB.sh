#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
git init
git add .
git commit -m "feat: initial open-source release of AIONS Terminator Office (pure Rust)"
gh repo create Marcin-Szul/aions-terminator-office --public --source=. --push
