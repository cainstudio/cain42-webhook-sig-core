# Webhook Sig Core (Open Core)

## Security fixes, 24 December 2026 (version 0.2.0)

Version 0.1.0 should not be used. These problems were found and fixed by CAIN after an outside scan listed this repository as unchanged. **Nobody outside CAIN has retested it yet.** The attacks are kept in `tests/test_hardening.py`.

- A malformed header is refused. It used to raise an error or be read in more than one way.
- An empty secret and an unusable time window are errors.
- `verify(..., seen={})` refuses a message that was already received.

**Limits.** Without `seen`, a captured message can be sent again until its time window ends. Several processes need a shared store.
