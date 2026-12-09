#!/bin/sh
# Build the Python the hub borrows when its own firmware has none.
#
# WAE 67 ships no interpreter at all, and the agent and the whole flash chain
# are Python: ctypes (for libc's mlock), mmap, fcntl, urllib, subprocess. So a
# portable CPython is carried in the tool and unpacked into the unit's /tmp.
#
# Why this build: python-build-standalone's x86_64-unknown-linux-gnu needs
# only GLIBC_2.17, and the hub is a glibc Yocto. A static musl build would be
# tidier but cannot dlopen libc.so.6, which is where mlock comes from, and
# rewriting the page locking in a flash writer to save a megabyte is not a
# trade worth making.
#
# usage: sh hubpython.sh [outdir]      (needs curl, tar and objdump)
set -e
out=${1:-/root/dolby/py}
V=3.11.18
TAG=20261201
URL="https://github.com/astral-sh/python-build-standalone/releases/download/$TAG/cpython-$V%2B$TAG-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
# The upstream tarball, so a rebuild that silently got a different one is loud.
WANT=7fd4150a294393de06f419a5b4f4b76ade73ca6f8e976efc3363e7fe5a2044b2

mkdir -p "$out"
cd "$out"
if [ ! -f orig.tar.gz ]; then
    echo "downloading cpython $V"
    curl -sL --max-time 600 -o orig.tar.gz "$URL"
fi
got=$(sha256sum orig.tar.gz | cut -d' ' -f1)
if [ "$got" != "$WANT" ]; then
    echo "the upstream tarball is not the one this was built against:"
    echo "  wanted $WANT"
    echo "  got    $got"
    exit 1
fi

rm -rf python
tar xzf orig.tar.gz
L=python/lib/python3.11

# `bin/python3.11` is statically linked against libpython, so the 21 MB shared
# copy beside it is for embedders and nothing here loads it.
rm -f python/lib/libpython3.11.so.1.0 python/lib/libpython3.11.a
# Tcl/Tk, which came along for tkinter.
rm -rf python/lib/tcl8 python/lib/tcl8.6 python/lib/tcl9 python/lib/tcl9.0 \
       python/lib/tk8.6 python/lib/tk9.0 python/lib/itcl* python/lib/thread* \
       python/lib/sqlite3*
rm -f python/lib/libtcl*.so* python/lib/libtk*.so* python/lib/libsqlite3*
# Headers, man pages, pip, and the build machinery for compiling extensions.
rm -rf python/include python/share "$L/site-packages" \
       "$L/config-3.11-x86_64-linux-gnu" "$L/ensurepip" "$L/distutils" \
       "$L/venv" "$L/lib2to3"
# Everything no part of the chain reaches.
rm -rf "$L/test" "$L/idlelib" "$L/tkinter" "$L/turtledemo" "$L/pydoc_data" \
       "$L/asyncio" "$L/multiprocessing" "$L/concurrent" "$L/unittest" \
       "$L/curses" "$L/dbm" "$L/sqlite3" "$L/zoneinfo" "$L/wsgiref" \
       "$L/xmlrpc" "$L/turtle.py" "$L/doctest.py" "$L/pydoc.py" "$L/pdb.py"
for m in _tkinter _sqlite3 _curses _curses_panel _dbm _gdbm _asyncio \
         _multiprocessing _xxsubinterpreters readline nis ossaudiodev \
         spwd audioop _decimal _zoneinfo; do
    rm -f "$L/lib-dynload/$m"*.so
done
find python -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
find python -name '*.pyc' -delete 2>/dev/null || true
rm -f python/bin/pip* python/bin/idle* python/bin/2to3* python/bin/pydoc*

echo "unpacked size: $(du -sh python | cut -f1)"
echo "glibc it needs: $(objdump -T python/bin/python3.11 | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1)"

echo "== the chain, on this build"
cp "$(dirname "$0")"/../liberace/blobs/hub/*.py . 2>/dev/null || \
    cp /root/dolby/src/liberace/blobs/hub/*.py .
cat > _need.py <<'PY'
import binascii, ctypes, fcntl, json, mmap, os, re, resource
import signal, struct, subprocess, sys, time
from urllib.request import urlopen, Request
libc = ctypes.CDLL("libc.so.6", use_errno=True)
buf = mmap.mmap(-1, 4096)
addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
if libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(4096)) != 0:
    raise SystemExit("mlock failed, which the SMM buffer needs")
sys.path.insert(0, ".")
import afu, board, bootvar, smm, spi          # noqa: F401
import py_compile
py_compile.compile("agent.py", cfile="/tmp/_a.pyc", doraise=True)
print("python %s: every import the chain makes, mlock, and the agent compile"
      % sys.version.split()[0])
PY
PYTHONDONTWRITEBYTECODE=1 ./python/bin/python3.11 _need.py

echo "-- an HTTP POST, which is how the agent checks in"
python3 -c "
import http.server, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('content-length') or 0)
        self.rfile.read(n)
        self.send_response(200); self.send_header('content-length','2')
        self.end_headers(); self.wfile.write(b'ok')
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', 18399), H).handle_request()
" &
sleep 1
PYTHONDONTWRITEBYTECODE=1 ./python/bin/python3.11 -c "
import urllib.request
r = urllib.request.urlopen(urllib.request.Request(
    'http://127.0.0.1:18399/checkin', data=b'{\"pid\":1}',
    headers={'content-type': 'application/json'}), timeout=10)
assert r.read() == b'ok'
print('checked in over HTTP like the agent does')
"
wait 2>/dev/null || true

rm -f _need.py afu.py agent.py board.py bootvar.py smm.py spi.py
rm -f hubpython.tar.gz
tar czf hubpython.tar.gz python
echo
ls -l hubpython.tar.gz
sha256sum hubpython.tar.gz
