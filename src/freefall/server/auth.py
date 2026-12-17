"""Mutual authentication between the app and the brain.

The app streams the screen and microphone to whatever answers on the brain
port, and runs every command it gets back. So each side proves it holds a
shared secret before anything else happens:

1. The client sends a fresh random nonce and HMAC(token, "client" + nonce)
   in `session.create`.
2. The brain checks that proof (and that the nonce is new), then answers
   `session.created` with HMAC(token, "brain" + nonce).
3. The client sends no frames, audio or text, and runs no commands, until it
   has checked the brain's proof.

A program that grabs the port first never learns the token, so it can
neither produce the brain's proof nor reuse the client's.

The token comes from FREEFALL_BRAIN_TOKEN, else from ~/.freefall/brain.token
(created 0600 on first use inside the 0700 ~/.freefall). Other macOS users
cannot read it. For a brain on another machine, set the same
FREEFALL_BRAIN_TOKEN on both sides.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from collections import OrderedDict
from pathlib import Path

TOKEN_ENV = "FREEFALL_BRAIN_TOKEN"
TOKEN_FILE = "brain.token"
NONCE = re.compile(r"^[0-9a-f]{32,128}$")
CLIENT_LABEL = b"freefall-client\n"
BRAIN_LABEL = b"freefall-brain\n"


def private_dir() -> Path:
    """~/.freefall, created 0700 and refused if anyone else can reach it."""
    directory = Path.home() / ".freefall"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("~/.freefall must be private (0700)")
    return directory


def _valid(token: str) -> bool:
    return len(token) >= 32 and token.isascii() and token.isprintable() and " " not in token


def brain_token() -> str:
    """The shared secret: environment first, else the private token file."""
    env = os.environ.get(TOKEN_ENV, "").strip()
    if env:
        if not _valid(env):
            raise ValueError(f"{TOKEN_ENV} must be 32+ printable ASCII characters with no spaces")
        return env
    path = private_dir() / TOKEN_FILE
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32) + "\n")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as fh:
        info = os.fstat(fh.fileno())
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError(f"~/.freefall/{TOKEN_FILE} must be private (0600)")
        token = fh.read().strip()
    if not _valid(token):
        raise ValueError(f"~/.freefall/{TOKEN_FILE} is not a valid token; delete it to make a new one")
    return token


def _mac(token: str, label: bytes, nonce: str) -> str:
    return hmac.new(token.encode(), label + nonce.encode(), hashlib.sha256).hexdigest()


def client_proof(token: str, nonce: str) -> str:
    return _mac(token, CLIENT_LABEL, nonce)


def brain_proof(token: str, nonce: str) -> str:
    return _mac(token, BRAIN_LABEL, nonce)


def hello(token: str, nonce: str | None = None) -> dict:
    """The `auth` object a client puts in `session.create`."""
    nonce = nonce or secrets.token_hex(32)
    return {"nonce": nonce, "proof": client_proof(token, nonce)}


class Verifier:
    """Brain side: checks client proofs and refuses reused nonces."""

    def __init__(self, token: str, remember: int = 4096):
        self.token = token
        self.seen: OrderedDict[str, None] = OrderedDict()
        self.remember = remember

    def verify(self, auth) -> str:
        """Return the brain's proof for a valid `auth`, else raise ValueError."""
        if not isinstance(auth, dict):
            raise ValueError("missing auth")
        nonce, proof = auth.get("nonce"), auth.get("proof")
        if not isinstance(nonce, str) or not isinstance(proof, str) or not NONCE.match(nonce):
            raise ValueError("malformed auth")
        if not hmac.compare_digest(proof.encode(), client_proof(self.token, nonce).encode()):
            raise ValueError("bad proof")
        if nonce in self.seen:
            raise ValueError("nonce reused")
        self.seen[nonce] = None
        while len(self.seen) > self.remember:
            self.seen.popitem(last=False)
        return brain_proof(self.token, nonce)
