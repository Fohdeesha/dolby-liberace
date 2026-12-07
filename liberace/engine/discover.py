"""Sweep the network for candidate hubs.

Cheap things first: one UDP packet to every address so the kernel fills in its
neighbour table (which needs no privileges and is what the OUI check reads),
then a short tcp/22 probe, and only the handful that answer are asked the
slower questions - TLS certificate, SSH banner, hardware address.

Nothing here opens an epsh session. A CLI session holds one of the hub's few
shell slots for about three minutes after it is used, so discovery must stay
clear of it or scanning a network would lock out the thing being scanned.
"""
import concurrent.futures
import socket
import threading

from . import identify, log


def warm_arp(hosts, workers=256, timeout=2.0):
    """Touch every address so the OS resolves it.

    A UDP packet to a closed port needs no privileges and still makes the
    kernel send an ARP request, which is all the OUI check needs.
    """
    sem = threading.Semaphore(workers)
    threads = []

    def poke(ip):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.2)
            try:
                s.sendto(b"\0", (ip, 9))
            finally:
                s.close()
        except OSError:
            pass
        finally:
            sem.release()

    for ip in hosts:
        sem.acquire()
        t = threading.Thread(target=poke, args=(ip,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout)


def targets(subnet=None, all_interfaces=False):
    """Every address to check.

    By default only the subnet the default route goes out of, because this
    machine may well also be on VPNs and container bridges that have nothing to
    do with any hub.
    """
    if subnet:
        if "/" not in subnet:
            return [subnet]
        net, prefix = subnet.split("/")
        return identify.hosts_of(net, int(prefix))

    nets = identify.local_subnets() if all_interfaces else [identify.primary_subnet()]
    out = []
    for entry in nets:
        if not entry:
            continue
        addr, prefix = entry
        if prefix < 20:
            log.warn("skipping %s/%d, too large to sweep" % (addr, prefix))
            continue
        log.info("sweeping %s/%d" % (addr, prefix))
        out += [h for h in identify.hosts_of(addr, prefix) if h != addr]
    return out


def _answers(host):
    """Is anything a hub listens on open here?

    All three ports, not just ssh: what makes a unit a hub is a Dolby hardware
    address with one of its ports open, and a unit whose ssh is shut would
    otherwise never be looked at. tcp/22 is tried first because it is the one
    that is nearly always open, so the other two usually cost nothing.
    """
    for port in identify.HUB_PORTS:
        if identify.tcp_open(host, port, 1.5):
            return True
    return False


def scan(subnet=None, workers=64, on_found=None, all_interfaces=False):
    """Return every candidate hub found. Confirmed ones first."""
    addrs = targets(subnet, all_interfaces=all_interfaces)
    log.info("%d addresses to check" % len(addrs))
    warm_arp(addrs)

    live = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(workers, 8) * 4) as ex:
        for ip, up in zip(addrs, ex.map(_answers, addrs)):
            if up:
                live.append(ip)
    log.info("%d answered on %s" % (len(live),
                                    ", ".join("tcp/%d" % p for p in identify.HUB_PORTS)))

    hubs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(identify.identify, live):
            if not res["is_hub"]:
                continue
            hubs.append(res)
            log.ok(identify.describe(res))
            if on_found:
                on_found(res)

    hubs.sort(key=lambda h: h["host"])
    return hubs


def one(host):
    """Identify a single address that the user named."""
    res = identify.identify(host)
    if res["is_hub"]:
        log.ok(identify.describe(res))
        log.debug("matched because: %s" % res["why"])
    else:
        log.fail("%s is not a Voice Hub: %s"
                 % (host, "no Dolby hardware address and no device certificate"))
    return res
