"""Beginner cryptography learning tools. Local only; no cracking."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import urllib.parse
from datetime import datetime, timezone


def lesson() -> str:
    return """Onyx cryptography lesson

Cryptography is about protecting information.
Beginners often mix up three different ideas:

1. Encoding
   Encoding changes how data looks so computers can carry it.
   Example: Base64 turns text into letters, numbers, +, /, and =.
   Anyone can decode it. Encoding is NOT protection.
   Try: python3 -m onyx crypto encode "hello"
   Then: python3 -m onyx crypto decode aGVsbG8=

2. Hashing
   A hash is a one-way fingerprint of data.
   The same input gives the same fingerprint. A tiny change gives a
   very different fingerprint. You are not meant to reverse it.
   Websites should store password hashes, not plain passwords.
   Try: python3 -m onyx crypto hash "hello"

3. Encryption
   Encryption scrambles data with a key. With the right key, it can
   be unscrambled. HTTPS/TLS uses encryption so people on the network
   cannot read your traffic.
   Onyx does not teach you to break encryption.

4. Tokens and JWTs
   A JWT is a signed token with readable parts. The middle part is
   usually Base64URL-encoded JSON, so it is readable, not secret.
   The signature is what stops tampering.
   Try: python3 -m onyx crypto jwt <token>
   Never paste a real private token into a website. Onyx reads it locally.

5. Cookies
   Session cookies prove you are logged in. Good flags:
   Secure = only send over HTTPS.
   HttpOnly = JavaScript cannot read it.
   SameSite = helps stop cross-site misuse.
   Try: python3 -m onyx crypto cookie "session=demo; Secure; HttpOnly; SameSite=Lax"

Next step: python3 -m onyx crypto encode "hello"
"""


def encode_text(text: str) -> str:
    raw = text.encode()
    return "\n".join([
        f"Original: {text}",
        f"Base64: {base64.b64encode(raw).decode()}",
        f"Hex: {raw.hex()}",
        f"URL-encoded: {urllib.parse.quote(text)}",
        "",
        "Remember: encoding is readable by anyone. It is not encryption.",
        "Next, decode the Base64 value:",
        f"  python3 -m onyx crypto decode {base64.b64encode(raw).decode()}",
    ])


def decode_text(value: str) -> str:
    lines = [f"Input: {value}"]
    try:
        lines.append("Base64 decoded: " + base64.b64decode(value, validate=True).decode(errors="replace"))
    except Exception:
        lines.append("Base64 decoded: not valid Base64")
    try:
        lines.append("Hex decoded: " + bytes.fromhex(value).decode(errors="replace"))
    except Exception:
        lines.append("Hex decoded: not valid hex")
    lines.append("URL decoded: " + urllib.parse.unquote(value))
    lines += ["", "If this decoded easily, it was encoding, not protection.",
              "Next step: python3 -m onyx crypto lesson"]
    return "\n".join(lines)


def hash_text(text: str) -> str:
    raw = text.encode()
    return "\n".join([
        f"Original: {text}",
        f"MD5: {hashlib.md5(raw).hexdigest()}",
        f"SHA-1: {hashlib.sha1(raw).hexdigest()}",
        f"SHA-256: {hashlib.sha256(raw).hexdigest()}",
        "",
        "MD5 and SHA-1 are old and weak for security. SHA-256 is common.",
        "Passwords need slow password hashing such as bcrypt, scrypt, or Argon2,",
        "not a fast hash by itself.",
        "Next step: change one letter and hash again to see the fingerprint change.",
    ])


def identify_hash(value: str) -> str:
    value = value.strip()
    guesses = []
    if re.fullmatch(r"[a-fA-F0-9]{32}", value):
        guesses.append("32 hex characters: could be MD5")
    if re.fullmatch(r"[a-fA-F0-9]{40}", value):
        guesses.append("40 hex characters: could be SHA-1")
    if re.fullmatch(r"[a-fA-F0-9]{64}", value):
        guesses.append("64 hex characters: could be SHA-256")
    if value.startswith(("$2a$", "$2b$", "$2y$")):
        guesses.append("bcrypt password hash")
    if value.startswith("$argon2"):
        guesses.append("Argon2 password hash")
    if not guesses:
        guesses.append("No common hash format recognized")
    return "\n".join([
        f"Value length: {len(value)} characters",
        *guesses,
        "",
        "This only guesses the format. It does not crack or reverse anything.",
        "Next step: python3 -m onyx crypto lesson",
    ])


def _b64url_json(part: str):
    padded = part + "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def decode_jwt(token: str) -> str:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return ("That does not look like a JWT.\n"
                "A JWT has 3 parts separated by dots: header.payload.signature\n"
                "Next step: python3 -m onyx crypto lesson")
    try:
        header = _b64url_json(parts[0])
        payload = _b64url_json(parts[1])
    except Exception as exc:
        return f"Could not decode that JWT locally: {exc}\nNext step: python3 -m onyx crypto lesson"
    lines = [
        "JWT decoded locally. Nothing was sent anywhere.",
        "",
        "Header:",
        json.dumps(header, indent=2, sort_keys=True),
        "",
        "Payload:",
        json.dumps(payload, indent=2, sort_keys=True),
        "",
        "The payload is readable. Do not put secrets in a JWT payload.",
        "The signature part is not shown as readable JSON; it proves tampering.",
    ]
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        lines.append("Warning: alg=none means no signature. That is dangerous if a server accepts it.")
    exp = payload.get("exp")
    if isinstance(exp, (int, float)):
        when = datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        state = "expired" if exp < datetime.now(timezone.utc).timestamp() else "not expired yet"
        lines.append(f"Expiry: {when} ({state})")
    lines.append("Next step: python3 -m onyx crypto lesson")
    return "\n".join(lines)


def check_cookie(value: str) -> str:
    low = value.lower()
    checks = [
        ("Secure", "secure" in low, "only sent over HTTPS"),
        ("HttpOnly", "httponly" in low, "JavaScript cannot read it"),
        ("SameSite", "samesite" in low, "helps stop cross-site misuse"),
    ]
    lines = ["Cookie flag check", ""]
    for name, ok, meaning in checks:
        lines.append(f"{'OK' if ok else 'Missing'}: {name} - {meaning}")
    lines += ["",
              "For a login/session cookie, missing flags are worth reporting carefully.",
              "Next step: python3 -m onyx crypto lesson"]
    return "\n".join(lines)
