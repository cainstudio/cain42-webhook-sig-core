# Webhook Sig Core (Open Core)

## Fourth Grokbot audit, 24 December 2026 (version 0.2.1)

Fixed and tested by CAIN. **Nobody outside CAIN has retested this version yet.**

Found by CAIN: two threads could both accept the same message with a shared `seen`. That is now one step.

## Security fixes, 24 December 2026 (version 0.2.0)

Version 0.1.0 should not be used. These problems were found and fixed by CAIN after an outside scan listed this repository as unchanged. Grokbot retested it in its fourth audit. The attacks are kept in `tests/test_hardening.py`.

- A malformed header is refused. It used to raise an error or be read in more than one way.
- An empty secret and an unusable time window are errors.
- `verify(..., seen={})` refuses a message that was already received.

**Limits.** Without `seen`, a captured message can be sent again until its time window ends. Several processes need a shared store.
