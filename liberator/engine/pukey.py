"""Generate a Dolby Voice Hub / Room 'power user key' for a given device serial ID.

Reverse engineered from core_services (Cassata 5.0):

  parse  (0x619170): "XXXX:XXXX:XXXX:XXXX" -> v = w0<<48|w1<<32|w2<<16|w3
                     (a bare 16-hex-digit form is accepted too)
  verify (0x619250):
      a = v
      for i in 1..63:  a = rol64(a, i); a = a*M + A        (mod 2^64)
      X = bswap64(a)
      x0..x7 = X little-endian bytes
      crc_field  = x0<<24 | x1<<16 | x2<<8 | x3
      cap_byte   = x4                      <- returned to the caller, NOT in the CRC
      dur_sel    = (x5 >> 2) & 7
      start_hrs  = (x5 & 3) << 16 | x6 << 8 | x7
      buf[32]    = devid_be(4) | 00 | start_hrs_be(3) | 00 00 00 | dur_sel | 00*4 | SECRET16
      ok         = (crc32(buf) == crc_field)
      start      = 1451606400 + start_hrs*3600          (2016-01-01 UTC)
      end        = 0x7fffffff            if dur_sel == 7
                 = start                 if dur_sel == 0
                 = start + (TBL[dur_sel]+1)*3600 otherwise
      now < start -> 302 "not valid yet";  now >= end -> 301 "expired";  else 0 "valid"

usage: pukey.py <serial-id> [cap_byte] [dur_sel] [start_hours]
       e.g. pukey.py 2213
"""
import sys
import zlib

M = 0xC097EF87329E28A5
A = 0x3F681078CD61D75B
MASK = (1 << 64) - 1
SECRET = (0x860A1E0BEE4B5447).to_bytes(8, "little") + (0xC074FD5789490949).to_bytes(8, "little")
EPOCH = 0x5685C180  # 1451606400 == 2016-01-01T00:00:00Z


def rol64(v, n):
    n &= 63
    return ((v << n) | (v >> (64 - n))) & MASK if n else v


def ror64(v, n):
    n &= 63
    return ((v >> n) | (v << (64 - n))) & MASK if n else v


def scramble(v):
    a = v
    for i in range(1, 64):
        a = rol64(a, i)
        a = (a * M) & MASK
        a = (a + A) & MASK
    return int.from_bytes(a.to_bytes(8, "big"), "little")  # bswap64


def unscramble(x):
    a = int.from_bytes(x.to_bytes(8, "big"), "little")  # undo bswap64
    minv = pow(M, -1, 1 << 64)
    for i in range(63, 0, -1):
        a = (a - A) & MASK
        a = (a * minv) & MASK
        a = ror64(a, i)
    return a


def build(devid, cap=0xFF, dur_sel=7, start_hrs=0):
    buf = bytearray(16)
    buf[0:4] = devid.to_bytes(4, "big")
    buf[4] = 0
    buf[5] = (start_hrs >> 16) & 0xFF
    buf[6] = (start_hrs >> 8) & 0xFF
    buf[7] = start_hrs & 0xFF
    buf[11] = dur_sel & 7
    crc = zlib.crc32(bytes(buf) + SECRET) & 0xFFFFFFFF

    xb = bytearray(8)
    xb[0] = (crc >> 24) & 0xFF
    xb[1] = (crc >> 16) & 0xFF
    xb[2] = (crc >> 8) & 0xFF
    xb[3] = crc & 0xFF
    xb[4] = cap & 0xFF
    xb[5] = ((dur_sel & 7) << 2) | ((start_hrs >> 16) & 3)
    xb[6] = (start_hrs >> 8) & 0xFF
    xb[7] = start_hrs & 0xFF
    X = int.from_bytes(bytes(xb), "little")

    key = unscramble(X)
    assert scramble(key) == X, "scramble round-trip failed"
    return key, crc, X


def fmt(key):
    w = [(key >> 48) & 0xFFFF, (key >> 32) & 0xFFFF, (key >> 16) & 0xFFFF, key & 0xFFFF]
    return "%04x:%04x:%04x:%04x" % tuple(w)


def main():
    devid = int(sys.argv[1])
    cap = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0xFF
    dur = int(sys.argv[3], 0) if len(sys.argv) > 3 else 7
    start = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0

    key, crc, X = build(devid, cap, dur, start)
    print("device serial id : %d" % devid)
    print("cap byte         : 0x%02x" % cap)
    print("duration selector: %d%s" % (dur, "  (never expires)" if dur == 7 else ""))
    print("start            : %d hours after 2016-01-01 (unix %d)" % (start, EPOCH + start * 3600))
    print("crc32            : 0x%08x" % crc)
    print("descrambled X    : 0x%016x" % X)
    print()
    print("KEY              : %s" % fmt(key))
    print("KEY (16 hex)     : %016x" % key)


if __name__ == "__main__":
    main()
