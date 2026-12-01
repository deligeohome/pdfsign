"""Encrypted storage of the token password/PIN, bound to one hardware token.

The token needs the *plain* password at every login, so a one-way hash cannot be used. Instead:

* the password is encrypted with AES-256-GCM and written to the [stored_secret] section of
  credentials.ini;
* the 256-bit key is random and kept in the desktop keyring (GNOME Keyring / KWallet via the
  Secret Service; unlocked by your login). Without a keyring (e.g. a headless machine) the key is
  derived from /etc/machine-id + the token identity + a random salt, which only protects a copy
  of the file taken to another machine; `pdfsign info` shows which kind is in use;
* the token serial number and certificate fingerprint are bound into the ciphertext (GCM
  associated data), so the stored secret is never sent to any other token;
* it is only written after the token ACCEPTED the password, so a typo is never stored.

`pdfsign reset-password` (GUI: "Forget stored password") removes it.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import config
from .config import ConfigError, _check_private

SECTION = "stored_secret"
SERVICE = "pdfsign"
VERSION = "1"


@dataclass(frozen=True)
class TokenId:
    serial: str
    cert_sha256: str

    @classmethod
    def of(cls, tok) -> "TokenId":
        serial = tok.lib.getTokenInfo(tok.slot).serialNumber.strip()
        return cls(serial, hashlib.sha256(tok.cert_der).hexdigest())

    @property
    def account(self) -> str:                       # keyring entry name
        return f"{self.serial}:{self.cert_sha256[:16]}"

    def aad(self, secret_type: str) -> bytes:
        return f"pdfsign-v{VERSION}|{self.serial}|{self.cert_sha256}|{secret_type}".encode()


# ------------------------------------------------------------------ file section I/O
def _read_section(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    _check_private(path)
    import configparser
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(path, encoding="utf-8")
    return dict(cp[SECTION]) if cp.has_section(SECTION) else {}


_SECTION_RE = re.compile(r"^\[" + SECTION + r"\][^\[]*", re.M)


def _write_section(path: Path, values: dict[str, str] | None) -> None:
    """Replace (or remove, values=None) the [stored_secret] section; other text is kept."""
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    text = _SECTION_RE.sub("", text).rstrip("\n")
    if values:
        block = "\n".join([f"[{SECTION}]",
                           "# Encrypted - written by pdfsign; remove with: pdfsign reset-password"] +
                          [f"{k} = {v}" for k, v in values.items()])
        text = (text + "\n\n" if text else "") + block
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    os.replace(tmp, path)


# ------------------------------------------------------------------ keys
def _keyring():
    if os.environ.get("PDFSIGN_KEYSTORE", "").lower() == "machine":
        return None
    try:
        import keyring
        from keyring.backends import fail
        kr = keyring.get_keyring()
        if isinstance(kr, fail.Keyring) or kr.priority <= 0:
            return None
        return keyring
    except Exception:  # noqa: BLE001 - no usable keyring
        return None


def _machine_key(tid: TokenId, salt: bytes) -> bytes:
    try:
        mid = Path("/etc/machine-id").read_bytes().strip()
    except OSError:
        mid = b"no-machine-id"
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"pdfsign-machine-key|" + tid.aad("key")).derive(mid)


# ------------------------------------------------------------------ public API
def status(tid: TokenId | None = None) -> str:
    sec = _read_section(config.CREDENTIALS_FILE)
    if not sec:
        return "none"
    where = "desktop keyring" if sec.get("key_store") == "keyring" else "machine-bound key (no keyring)"
    if tid and (sec.get("token_serial") != tid.serial or sec.get("cert_sha256") != tid.cert_sha256):
        return f"stored for ANOTHER token (serial {sec.get('token_serial')}) - not used"
    return f"encrypted {sec.get('secret_type', '?')} for token {sec.get('token_serial')} ({where})"


def load(tid: TokenId, secret_type: str) -> str | None:
    """The stored secret for this token, or None. Raises ConfigError when it cannot be used."""
    sec = _read_section(config.CREDENTIALS_FILE)
    if not sec:
        return None
    if config.FAILURE_MARKER.exists():
        raise ConfigError(
            f"A previous attempt with the stored secret was REJECTED "
            f"({config.FAILURE_MARKER.read_text().strip()}). It is disabled to protect the token. "
            f"Type it manually, or reset it:  pdfsign reset-password")
    if sec.get("token_serial") != tid.serial or sec.get("cert_sha256") != tid.cert_sha256:
        raise ConfigError(f"The stored secret belongs to another token (serial "
                          f"{sec.get('token_serial')}); this one is {tid.serial}.")
    if sec.get("secret_type") != secret_type:
        raise ConfigError(f"The stored secret is a {sec.get('secret_type')}, but unlocking with a "
                          f"{secret_type} was requested.")
    try:
        nonce, data = base64.b64decode(sec["nonce"]), base64.b64decode(sec["data"])
        if sec.get("key_store") == "keyring":
            kr = _keyring()
            if kr is None:
                raise ConfigError("The stored secret's key is in the desktop keyring, which is not "
                                  "available now (locked or no session).")
            k = kr.get_password(SERVICE, tid.account)
            if not k:
                raise ConfigError("The key of the stored secret is missing from the desktop keyring. "
                                  "Run: pdfsign reset-password")
            key = base64.b64decode(k)
        else:
            key = _machine_key(tid, base64.b64decode(sec["salt"]))
        return AESGCM(key).decrypt(nonce, data, tid.aad(secret_type)).decode("utf-8")
    except ConfigError:
        raise
    except Exception as e:  # noqa: BLE001 - tampered, wrong key, malformed
        raise ConfigError(f"The stored secret cannot be decrypted ({type(e).__name__}). "
                          f"Run: pdfsign reset-password") from None


def save(tid: TokenId, secret_type: str, secret: str) -> str:
    """Encrypt and store. Call only after the token accepted `secret`. Returns where the key is."""
    kr = _keyring()
    key, salt, store = None, b"", "keyring"
    if kr is not None:
        try:
            key = AESGCM.generate_key(bit_length=256)
            kr.set_password(SERVICE, tid.account, base64.b64encode(key).decode())
        except Exception:  # noqa: BLE001 - keyring locked / refused
            key = None
    if key is None:
        store, salt = "machine", os.urandom(16)
        key = _machine_key(tid, salt)
    nonce = os.urandom(12)
    data = AESGCM(key).encrypt(nonce, secret.encode("utf-8"), tid.aad(secret_type))
    values = {"version": VERSION, "token_serial": tid.serial, "cert_sha256": tid.cert_sha256,
              "secret_type": secret_type, "key_store": store,
              "nonce": base64.b64encode(nonce).decode(), "data": base64.b64encode(data).decode()}
    if salt:
        values["salt"] = base64.b64encode(salt).decode()
    _write_section(config.CREDENTIALS_FILE, values)
    return "desktop keyring" if store == "keyring" else "machine-bound key"


def reset() -> list[str]:
    """Forget the stored secret (file section + keyring key) and the failure marker."""
    done = []
    sec = _read_section(config.CREDENTIALS_FILE)
    if sec:
        kr = _keyring()
        if kr is not None and sec.get("key_store") == "keyring":
            try:
                kr.delete_password(SERVICE, f"{sec.get('token_serial')}:{sec.get('cert_sha256', '')[:16]}")
                done.append("key removed from the desktop keyring")
            except Exception:  # noqa: BLE001 - already gone
                pass
        _write_section(config.CREDENTIALS_FILE, None)
        done.append(f"encrypted secret removed from {config.CREDENTIALS_FILE}")
    if config.FAILURE_MARKER.exists():
        config.FAILURE_MARKER.unlink()
        done.append("failure marker removed")
    return done


# ------------------------------------------------------------------ plaintext (old versions)
_PLAIN_RE = re.compile(r"^(\s*signature_(?:password|pin)\s*=)[ \t]*\S.*$", re.M)


def plaintext_present() -> bool:
    p = config.CREDENTIALS_FILE
    return p.exists() and bool(_PLAIN_RE.search(p.read_text(encoding="utf-8")))


def remove_plaintext() -> None:
    p = config.CREDENTIALS_FILE
    text = p.read_text(encoding="utf-8")
    new = _PLAIN_RE.sub(r"\1", text)
    if new != text:
        fd = os.open(p.with_name(p.name + ".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new)
        os.replace(p.with_name(p.name + ".tmp"), p)
