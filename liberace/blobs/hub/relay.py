#!/usr/bin/env python3
"""Put the hub's own control channel back on the network, from the hub.

Runs on the hub, as root. Python 3.5: no f-strings.

`core_services` serves the WebChannel on tcp/12345, and everything this tool
does at the end of a run goes through it: the mark a later scan reads, the
splash screen, and putting the unit's log settings back. On K0005169 that
channel answered at 354 s and was refused from 553 s to the end of the run,
with root held on the unit the whole time and nothing looking at why.

Binding **the unit's own address** and forwarding to 127.0.0.1 is allowed
exactly when the channel is not already on the network: a server already bound
to 0.0.0.0 makes this bind fail, and that is the case where nothing is needed.
So this can never take a working channel away - it can only add one.

usage: relay.py <address to bind> [port] [seconds]
"""
import os
import signal
import socket
import sys
import threading

PIDFILE = "/tmp/.dvh-relay.pid"
DEFAULT_PORT = 12345
DEFAULT_LIFE = 1800


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            s.close()
        except Exception:
            pass


def serve(bind_ip, port, life):
    srv = socket.socket()
    # No SO_REUSEADDR: a bind that only succeeds because of it would be one
    # fighting a server that is already there, which is the one thing this
    # must not do.
    srv.bind((bind_ip, port))
    srv.listen(8)
    print("OK relaying %s:%d to 127.0.0.1:%d" % (bind_ip, port, port))
    sys.stdout.flush()
    # A run that is killed must not leave this behind for ever.
    try:
        signal.alarm(int(life))
    except Exception:
        pass
    while True:
        try:
            client, _ = srv.accept()
        except Exception:
            return
        try:
            upstream = socket.create_connection(("127.0.0.1", port), timeout=10)
        except Exception:
            try:
                client.close()
            except Exception:
                pass
            continue
        for a, b in ((client, upstream), (upstream, client)):
            t = threading.Thread(target=pump, args=(a, b))
            t.daemon = True
            t.start()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    bind_ip = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PORT
    life = int(sys.argv[3]) if len(sys.argv) > 3 else DEFAULT_LIFE
    try:
        serve(bind_ip, port, life)
    except OSError as e:
        # The ordinary and welcome outcome: something is already serving that
        # address, which means the channel never needed this.
        print("not relaying: %s" % e)
        return 1
    finally:
        try:
            os.unlink(PIDFILE)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
