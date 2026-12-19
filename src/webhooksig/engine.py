from __future__ import annotations
import hmac, hashlib, time

def sign(secret: str, payload: bytes, *, timestamp: int|None=None) -> dict:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = str(ts).encode() + b'.' + payload
    sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return {'timestamp': ts, 'signature': sig, 'header': f't={ts},v1={sig}'}

def verify(secret: str, payload: bytes, header: str, *, tolerance_seconds: int=300, now: int|None=None) -> dict:
    now = int(time.time()) if now is None else int(now)
    parts = dict(item.split('=',1) for item in header.split(',') if '=' in item)
    ts = int(parts.get('t','0'))
    sig = parts.get('v1','')
    if not ts or not sig: return {'ok':False,'reason':'missing timestamp/signature'}
    if abs(now-ts) > tolerance_seconds: return {'ok':False,'reason':'timestamp outside tolerance'}
    expected = sign(secret, payload, timestamp=ts)['signature']
    ok = hmac.compare_digest(sig, expected)
    return {'ok':ok, 'reason':'ok' if ok else 'signature mismatch'}
