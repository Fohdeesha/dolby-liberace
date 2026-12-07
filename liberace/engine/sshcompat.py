"""Teach a modern paramiko the one algorithm the hub needs.

The hub runs dropbear 2016.74 and offers exactly one host key algorithm,
``ssh-rsa`` - RSA with SHA-1. paramiko 5 removed it, so a stock paramiko 5
cannot complete a key exchange with the hub at all: this is not about trusting
the key, because the client has to verify the server's signature over the
exchange hash before anything else happens.

Everything else the hub offers is still current, measured against the unit on
2026-12-04:

    kex       curve25519-sha256@libssh.org, ecdh-sha2-nistp{256,384,521}
    host key  ssh-rsa
    cipher    aes128-ctr, aes256-ctr
    mac       hmac-sha2-256, hmac-sha2-512

so the host key is the only gap. paramiko still reads and names ssh-rsa keys
(``RSAKey.name`` is ``ssh-rsa``); all it lacks is the SHA-1 entry in the hash
table that drives signing and verification, so adding that one entry is the
whole fix - which keeps paramiko's own short-signature zero-padding instead of
reimplementing it.

``ssh-rsa`` goes on the end of the preferred list, so a unit that ever offers
something better is still negotiated up.
"""
from cryptography.hazmat.primitives import hashes

import paramiko
from paramiko.transport import Transport

NAME = "ssh-rsa"
CERT = "ssh-rsa-cert-v01@openssh.com"


class RsaSha1Key(paramiko.RSAKey):
    HASHES = dict(paramiko.RSAKey.HASHES)
    HASHES[NAME] = hashes.SHA1
    HASHES[CERT] = hashes.SHA1


def install():
    """Make ssh-rsa usable as a host key. True if this paramiko needed it."""
    added = False
    if NAME not in Transport._key_info:
        Transport._key_info[NAME] = RsaSha1Key
        added = True
    if NAME not in Transport._preferred_keys:
        Transport._preferred_keys = tuple(Transport._preferred_keys) + (NAME,)
        added = True
    return added
