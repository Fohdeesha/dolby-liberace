#!/bin/sh
# Build the Linux executable. Output lands in /tmp/dolby-liberator-build/dist.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
work=${WORK:-/tmp/dolby-liberator-build}
mkdir -p "$work"
echo "building in $work"
python3 -m PyInstaller --clean --noconfirm \
    --distpath "$work/dist" --workpath "$work/build" \
    "$root/build/dolby-liberator.spec"
exe="$work/dist/dolby-liberator"
test -f "$exe" || { echo "no executable was produced"; exit 1; }
ls -lh "$exe"
"$exe" where
# never ship a one-file build without this: it is the only thing that tests
# what people actually download
sh "$root/build/smoke.sh" "$exe"
