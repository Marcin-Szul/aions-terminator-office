#!/usr/bin/env bash
set -euo pipefail
# 1. Start Bielik 11B v3.2 on llama-server (port 11452)
# llama-server -m Bielik-11B-v3.2-Instruct.Q4_K_M.gguf --alias bielik-11b-v3.2 --host 127.0.0.1 --port 11452 -ngl 46 -np 1 -fa on -c 16384 -ctk q8_0 -ctv q8_0 --jinja
# 2. Start LFM3-Omni-2B TTS/Duplex server (port 18082)
# 3. Run AIONS Pure-Rust Office + Neural Socket:
# terminator-agent --listen 127.0.0.1:4198 --b2-upstream 127.0.0.1:11452 --model bielik-11b-v3.2 --cortex-b2-upstream 127.0.0.1:11436 --cortex-model qwen3.6-armory --local-tools-only --worktree-root ./workspace
echo "See BIELIK-NEURAL-SOCKET-OMNI-PL.md for full setup."
