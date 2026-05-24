"""Cryptographic Anchor Fabric (CAF).

Tamper-evident append-only log with verifiable Merkle inclusion and
consistency proofs. See docs/DESIGN.md for the architecture.

Top-level usage:

    from caf import CAF, Envelope
    caf = CAF(log_dir="/var/lib/caf")
    receipt = caf.anchor(Envelope(envelope_id="abc", payload=b"..."))
    result  = caf.verify(receipt)
    proof   = caf.inclusion_proof("abc")
    head    = caf.current_head()
    cproof  = caf.consistency_proof(old_head, head)

Standalone verifiers (no instance required):

    from caf import verify_inclusion, verify_consistency
"""

__all__ = [
    # Public class
    "CAF",
    # Data types
    "AnchorReceipt", "ConsistencyProof", "Envelope", "InclusionProof",
    "LogHead", "VerificationResult",
    # Exceptions
    "AnchorClosed", "AnchoringFailure", "BackPressureError",
    "IdempotencyConflict", "LogCorruption", "ProofVerificationError",
    "UnknownEnvelope",
    # Standalone verifiers
    "verify_inclusion", "verify_consistency",
]

from .exceptions import (  # noqa: E402
    AnchorClosed, AnchoringFailure, BackPressureError, IdempotencyConflict,
    LogCorruption, ProofVerificationError, UnknownEnvelope,
)
from .types import (  # noqa: E402
    AnchorReceipt, ConsistencyProof, Envelope, InclusionProof, LogHead,
    VerificationResult,
)
from .verify import verify_consistency, verify_inclusion  # noqa: E402
from .fabric import CAF  # noqa: E402
