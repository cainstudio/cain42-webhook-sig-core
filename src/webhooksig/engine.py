from __future__ import annotations
import hmac, hashlib, re, threading, time

_HEADER = re.compile(r't=([1-9][0-9]{0,14}),v1=([0-9a-f]{64})')

_LOCK = threading.Lock()   # looking up and adding to `seen` is one step

def _key(secret: str) -> bytes:
    if not isinstance(secret, str) or not secret: raise ValueError('secret must be a non-empty string')
    return secret.encode()

def sign(secret: str, payload: bytes, *, timestamp: int|None=None) -> dict:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    if ts <= 0: raise ValueError('timestamp must be positive')
    sig = hmac.new(_key(secret), str(ts).encode() + b'.' + payload, hashlib.sha256).hexdigest()
    return {'timestamp': ts, 'signature': sig, 'header': f't={ts},v1={sig}'}

def verify(secret: str, payload: bytes, header: str, *, tolerance_seconds: int=300, now: int|None=None, seen: dict|None=None) -> dict:
    """A malformed header is refused, never an exception.

    A valid message can be sent again until it leaves the time window. Pass the same `seen` dict on every call to refuse
    repeats; several processes need a shared store with the same meaning."""
    if type(tolerance_seconds) is not int or tolerance_seconds < 0: raise ValueError('tolerance_seconds must be a whole number, 0 or more')
    now = int(time.time()) if now is None else int(now)
    m = _HEADER.fullmatch(header) if isinstance(header, str) else None
    if not m: return {'ok':False,'reason':'missing or malformed timestamp/signature'}
    ts, sig = int(m[1]), m[2]
    if not hmac.compare_digest(sig, sign(secret, payload, timestamp=ts)['signature']): return {'ok':False,'reason':'signature mismatch'}
    if abs(now-ts) > tolerance_seconds: return {'ok':False,'reason':'timestamp outside tolerance'}
    if seen is not None:
        with _LOCK:
            for old in [k for k, t in seen.items() if abs(now-t) > tolerance_seconds]: del seen[old]
            if sig in seen: return {'ok':False,'reason':'already received'}
            seen[sig] = ts
    return {'ok':True,'reason':'ok'}
