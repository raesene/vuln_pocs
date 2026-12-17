#!/bin/bash
# Fetch the published exploit sources used for the reproduction.
#
# The upstream repository has a 28 MB demo video; --depth 1 keeps it to one
# snapshot.  The exploit/ directory is intentionally not tracked by this repo
# (the root .gitignore pattern "exploit" matches directories too), so this
# script is the canonical way to obtain it.
set -euo pipefail

REPO="https://github.com/Rat5ak/ASSOC_ARRAY_SHORTCUT-CHAIN-EoP"
PIN="2fc6434762a9584353c2c6c6b4a85c188b86cc40"
DEST="$(cd "$(dirname "$0")/.." && pwd)/upstream"

if [ ! -d "$DEST/.git" ]; then
    git clone --depth 1 "$REPO" "$DEST"
fi
cd "$DEST"
HEAD="$(git rev-parse HEAD)"
if [ "$HEAD" != "$PIN" ]; then
    echo "warning: upstream HEAD is $HEAD (tested with $PIN)" >&2
fi
echo "sources at $DEST/exploit"
