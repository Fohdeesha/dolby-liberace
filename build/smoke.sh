#!/bin/sh
# Does the built binary actually work? Run this on the one-file build, always.
#
# This exists because a command shipped broken. `diagnose` imports its module
# inside the function that uses it, PyInstaller never saw it, and the frozen
# build had no such module - while the same command ran perfectly from source.
# Testing from source proves nothing about a one-file build: it finds its
# modules and its staged files a different way.
#
# Every command is run against an address in TEST-NET-3, which is reserved for
# documentation and can never be a real unit, so nothing is touched. What is
# being checked is only that each one gets far enough to fail on the network
# rather than on an import.
#
# usage: sh build/smoke.sh /path/to/dolby-liberace
set -e
exe=${1:?usage: smoke.sh <path to the built binary>}
dead=203.0.113.9          # reserved for documentation; never a real host
bad=0

say() { printf '  %-34s %s\n' "$1" "$2"; }

echo "smoke-testing $exe"
v=$("$exe" --version 2>&1) || { echo "  --version FAILED: $v"; exit 1; }
say "--version" "$v"

for cmd in scan info unlock stockcheck restore reboot ask sh bootorder board \
           microcode diagnose probe peek pull where; do
    out=$("$exe" "$cmd" --help 2>&1 || true)
    case "$out" in
        *"ImportError"*|*"ModuleNotFoundError"*|*"Traceback"*)
            say "$cmd --help" "BROKEN"; echo "$out" | tail -3; bad=1 ;;
        *) say "$cmd --help" "ok" ;;
    esac
done

# --help does not run the command body, so it cannot catch an import that
# happens inside it. These do: each reaches its import before it reaches the
# network, and then fails on the network, which is the wanted outcome.
# `probe` and `peek` are the two commands somebody else's unit gets run
# against, and neither of them was in this list.
for cmd in "diagnose $dead --watch 0" "info $dead" "stockcheck $dead --no-agent" \
           "microcode show $dead" "board $dead" \
           "probe $dead --only plain --seconds 1 --no-fresh" "peek $dead"; do
    out=$(timeout 70 "$exe" $cmd 2>&1 || true)
    case "$out" in
        *"ImportError"*|*"ModuleNotFoundError"*|*"cannot import name"*)
            say "$cmd" "BROKEN - missing module"; echo "$out" | tail -3; bad=1 ;;
        *) say "$cmd" "ran (reached the network)" ;;
    esac
done

if [ "$bad" != 0 ]; then
    echo "SMOKE TEST FAILED - do not ship this build"
    exit 1
fi
echo "all commands load and run"
