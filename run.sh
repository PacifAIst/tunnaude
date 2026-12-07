#!/usr/bin/env sh
# Linux/macOS: first run = create venv, install, self-test, setup, start. Later runs just start.
set -e
cd "$(dirname "$0")"
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
  .venv/bin/python selftest.py
fi
[ -f config.json ] || .venv/bin/python tunnaude.py setup
exec .venv/bin/python tunnaude.py serve
