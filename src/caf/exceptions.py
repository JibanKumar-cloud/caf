"""Public exception hierarchy for the CAF library.

All exceptions raised across the public API derive from AnchoringFailure,
so callers can `except AnchoringFailure` and get a fail-closed semantic.
"""


class AnchoringFailure(Exception):
    """Base class. Anchoring did not succeed; the caller MUST treat the
    operation as failed and NOT propagate the envelope downstream.
    """


class IdempotencyConflict(AnchoringFailure):
    """An envelope_id was reused with a different payload hash. The library
    refuses to anchor — same id MUST always carry the same payload.
    """


class BackPressureError(AnchoringFailure):
    """The library is shedding load to keep p99 latency under the
    configured bound. The caller should back off and retry later.
    """


class LogCorruption(AnchoringFailure):
    """The on-disk log file failed integrity checks during recovery or
    verification. The library refuses to operate on a corrupted log.
    """


class AnchorClosed(AnchoringFailure):
    """The Anchor instance has been closed; further operations are
    rejected.
    """


class UnknownEnvelope(AnchoringFailure):
    """No record found for the given envelope_id."""


class ProofVerificationError(AnchoringFailure):
    """A proof failed cryptographic verification."""
