#!/bin/sh
# Build the Linux UEFIExtract and UEFIReplace that ship in liberator/blobs/uefitool-linux.
#
# Why this exists: LongSoft publish Linux builds of UEFIExtract but not of
# UEFIReplace, which only lives on the `old_engine` branch (UEFITool 0.28, the
# same version as the Windows binary). Without it the Linux build could not
# rebuild the DXE modules, which was the one thing it could not do.
#
# Two things matter about how they are built:
#
#   * **statically.** UEFIReplace needs QtCore, and Debian's shared Qt5Core
#     drags in 44 MB, 31 MB of which is ICU locale data this tool never looks
#     at. A static Qt5Core configured with -no-icu removes all of it and leaves
#     one self-contained 5.6 MB binary with no libraries to find at run time.
#   * **from the same source as the Windows pair**, which is what lets the
#     output be compared byte for byte. It is: `tests/test_biosfix.py` rebuilds
#     two different units' firmware and checks the result against images built
#     on Windows, and all 16 MB match exactly.
#
# Needs: git, cmake, g++, make, and the headers below. Takes a few minutes,
# most of it Qt.
# What is in the tree was built from exactly these, on Debian 13 / GCC 14:
#
#   UEFIExtract   LongSoft/UEFITool @ 2e663c49b4ea21a87bb02b2eefdf4e5e11c09b4b  (tag A76, 2026-10-24)
#   UEFIReplace   LongSoft/UEFITool @ 8d6fa6539b1e52236b0905f3ad889a7590af6fb9  (old_engine, 2022-08-24)
#   Qt            Debian qtbase-opensource-src 5.15.15+dfsg, static, -no-icu
#
#   sha256  0d9b12289b2d73bcfcc9f4feff14d2aad2f22e405f52ef6c0a108f73af809d27  UEFIExtract
#   sha256  e513d82478a535c034a11c009f266b56a1eb8853c44907088cd2da1224d82a42  UEFIReplace
#
# Those hashes are provenance, not a reproducibility claim - a C++ build is not
# bit-reproducible across machines. What IS checked is the only thing that
# matters: that the firmware these produce is identical to the firmware the
# Windows binaries produce, which tests/test_biosfix.py asserts against
# known-good images from two different units.
set -e
out=${1:-$(cd "$(dirname "$0")/.." && pwd)/liberator/blobs/uefitool-linux}
work=${WORK:-/root/uefitool-build}
jobs=${JOBS:-$(nproc)}
log() { echo "=== $* ==="; }

mkdir -p "$work" "$out"
cd "$work"

log "dependencies"
DEBIAN_FRONTEND=noninteractive apt-get -y -qq install \
    git cmake g++ make zlib1g-dev libpcre2-dev libdouble-conversion-dev libzstd-dev \
    >/dev/null 2>&1 || echo "  install them yourself if this failed"

log "UEFIExtract, from the A76 tag (Qt-free already)"
[ -d uefitool-a76 ] || git clone -q --depth 1 --branch A76 https://github.com/LongSoft/UEFITool uefitool-a76
cd uefitool-a76/UEFIExtract
cmake -S . -B build-static -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXE_LINKER_FLAGS="-static" >/dev/null
cmake --build build-static -j"$jobs" >/dev/null
strip build-static/uefiextract
cp build-static/uefiextract "$out/UEFIExtract"
cd "$work"

log "a static, ICU-free Qt5Core (Debian's source: it has the GCC 14 patches)"
if [ ! -f qt/lib/libQt5Core.a ]; then
    apt-get -q source qtbase-opensource-src >/dev/null 2>&1
    qtsrc=$(ls -d qtbase-opensource-src-* | head -1)
    cd "$qtsrc"
    ./configure -static -release -opensource -confirm-license \
        -no-icu -no-glib -no-openssl -no-gui -no-widgets \
        -no-opengl -no-dbus -no-sql-sqlite \
        -nomake examples -nomake tests -nomake tools -prefix "$work/qt" >/dev/null
    make -j"$jobs" sub-src >/dev/null
    mkdir -p "$work/qt/lib" "$work/qt/bin"
    cp lib/libQt5Core.a "$work/qt/lib/"
    cp bin/qmake "$work/qt/bin/"
    cd "$work"
fi

log "UEFIReplace, from old_engine - the only branch that still has it"
[ -d uefitool-old ] || git clone -q --branch old_engine https://github.com/LongSoft/UEFITool uefitool-old
cd uefitool-old/UEFIReplace
rm -f Makefile
"$work"/qtbase-opensource-src-*/bin/qmake uefireplace.pro >/dev/null
make -j"$jobs" >/dev/null 2>&1 || true          # it links dynamically first
# relink everything statically, including Qt
g++ -Wl,-O1 -Wl,--gc-sections -static -o UEFIReplace-static ./*.o \
    "$work"/qtbase-opensource-src-*/lib/libQt5Core.a \
    -lm -lz -ldouble-conversion -lpcre2-16 -lzstd -lpthread
strip UEFIReplace-static
cp UEFIReplace-static "$out/UEFIReplace"

log "done"
cd "$out"
for f in UEFIExtract UEFIReplace; do
    chmod +x "$f"
    printf '%-14s %8s  ' "$f" "$(du -h "$f" | cut -f1)"
    if ldd "$f" >/dev/null 2>&1; then echo "DYNAMIC - that is wrong"; else echo "static"; fi
done
echo
echo "Now prove they agree with the Windows pair:"
echo "  DOLBY_IMAGES=<dir with dolby_jon.bin and jon_fullfix.bin> python3 -I tests/test_biosfix.py"
