#!/usr/bin/env bash
# wrapper: run flawdisc from anywhere
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHONPATH="$HERE${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m flawdisc "$@"
