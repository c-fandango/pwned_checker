#!/usr/bin/env bash
#
# Fetch the whole pwned-passwords corpus.
#
#   loader/download.sh ~/hibp
#
# Writes ~/hibp/pwnedpasswords/<PREFIX>.txt — one file per five-character hash
# prefix, 1,048,576 of them, 75.7 GB, about two hours. Each file is the raw
# body of https://api.pwnedpasswords.com/range/<PREFIX>: lines of
# "<35-char suffix>:<count>" separated by CRLF, sorted, with no trailing
# newline.
#
# ALWAYS FOLLOW THIS WITH loader/repair.sh. The downloader has been seen to
# exit 0 having written truncated files — 201 of them, plus one empty, on
# 2026-08-16 — and nothing further down the pipeline notices. See the README.
#
# Re-running skips files that already exist, so an interrupted download is
# resumed by repeating the command. That is also why a truncated file has to be
# found by size and deleted or overwritten: resuming will not touch it.
set -euo pipefail

DEST=${1:-$HOME/hibp}

# One file per prefix rather than the default single 75 GB text file. The load
# is then one file per row, resumable per prefix, and there is never a need to
# seek into something enormous.
MULTI_FILE="-s false"

# The default is eight times the processor count. 64 keeps the pipe full
# without being rude to a service that is answering a million requests for us.
PARALLELISM=64

mkdir -p "$DEST"
cd "$DEST"

# NixOS: the tool is a .NET global tool, and dotnet is not installed system
# wide. DOTNET_ROOT has to be set explicitly — nix-shell puts `dotnet` on PATH
# but the apphost the tool ships with looks for libhostfxr.so under DOTNET_ROOT
# and fails with "You must install .NET to run this application" without it.
#
#   nix-shell -p dotnet-sdk_8 --run 'dotnet tool install --global haveibeenpwned-downloader'
nix-shell -p dotnet-sdk_8 --run '
  export DOTNET_ROOT=$(dirname $(readlink -f $(which dotnet)))
  export DOTNET_CLI_TELEMETRY_OPTOUT=1
  export PATH="$PATH:$HOME/.dotnet/tools"
  exec haveibeenpwned-downloader '"$MULTI_FILE"' -p '"$PARALLELISM"' pwnedpasswords
'

echo
echo "files: $(find "$DEST/pwnedpasswords" -name '*.txt' | wc -l) (expected 1048576)"
echo "size:  $(du -sh "$DEST/pwnedpasswords" | cut -f1)"
echo
echo "now check it, because the count above does not mean the files are whole:"
echo "  loader/repair.sh $DEST/pwnedpasswords"
