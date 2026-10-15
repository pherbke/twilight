"""Signed Bitstring Status List adapter for the Twilight agreement core.

The adapter implements the status-specific path exercised by the paper: an
issuer signs a deterministic, gzip-compressed bitstring checkpoint; the holder
names that exact checkpoint and a public offer digest; the verifier authenticates
the checkpoint, rechecks the offer and freshness, and evaluates the status bit.

This module intentionally does not claim JSON-LD Data Integrity conformance or
lookup privacy.  A production W3C profile can wrap the same encoded bitstring
and checkpoint identity in its required credential proof representation.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import zlib
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .model import Checkpoint, EpochOffer


MIN_BITSTRING_BITS = 131_072


class StatusResult(str, Enum):
    VALID = "VALID"
    REVOKED = "REVOKED"
    REJECTED_EVIDENCE = "REJECTED_EVIDENCE"
    OFFER_EXPIRED = "OFFER_EXPIRED"
    UNKNOWN_STALE = "UNKNOWN_STALE"
    NO_COMMON_EPOCH = "NO_COMMON_EPOCH"


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if not value or any(character.isspace() for character in value):
        raise ValueError("invalid base64url value")
    padding = "=" * (-len(value) % 4)
    return base64.b64decode(value + padding, altchars=b"-_", validate=True)


def encode_status_list(revoked_indices: set[int], bit_length: int = MIN_BITSTRING_BITS) -> str:
    """Return a deterministic base64url(gzip(bitstring)) status-list payload."""

    if bit_length < MIN_BITSTRING_BITS or bit_length % 8:
        raise ValueError("bitstring length must be a byte-aligned W3C minimum")
    if any(index < 0 or index >= bit_length for index in revoked_indices):
        raise ValueError("status index is outside the bitstring")
    raw = bytearray(bit_length // 8)
    for index in revoked_indices:
        raw[index // 8] |= 1 << (index % 8)
    return _b64url_encode(gzip.compress(bytes(raw), compresslevel=9, mtime=0))


def decode_status(encoded_list: str, bit_length: int, index: int) -> bool:
    """Return True exactly when the selected status bit is set."""

    if bit_length < MIN_BITSTRING_BITS or bit_length % 8 or index < 0 or index >= bit_length:
        raise ValueError("invalid bitstring dimensions or status index")
    compressed = _b64url_decode(encoded_list)
    raw = gzip.decompress(compressed)
    if len(raw) != bit_length // 8:
        raise ValueError("decoded bitstring length does not match its declaration")
    return bool(raw[index // 8] & (1 << (index % 8)))


@dataclass(frozen=True)
class SignedBitstringCheckpoint:
    issuer: str
    epoch: int
    issued_at: datetime
    expires_at: datetime
    previous_root: str | None
    bit_length: int
    encoded_list: str
    signature: bytes = b""
    version: int = 1

    def canonical_body(self) -> bytes:
        payload = {
            "bit_length": self.bit_length,
            "encoded_list": self.encoded_list,
            "epoch": self.epoch,
            "expires_at": self.expires_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            "issued_at": self.issued_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            "issuer": self.issuer,
            "previous_root": self.previous_root,
            "type": "BitstringStatusListCheckpoint",
            "version": self.version,
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()

    @property
    def root(self) -> str:
        return hashlib.sha256(self.canonical_body()).hexdigest()

    @property
    def checkpoint(self) -> Checkpoint:
        return Checkpoint(
            issuer=self.issuer,
            epoch=self.epoch,
            root=self.root,
            issued_at=self.issued_at,
            expires_at=self.expires_at,
            previous_root=self.previous_root,
        )


def issue_bitstring_checkpoint(
    private_key: Ed25519PrivateKey,
    *,
    issuer: str,
    epoch: int,
    issued_at: datetime,
    expires_at: datetime,
    revoked_indices: set[int],
    previous_root: str | None = None,
    bit_length: int = MIN_BITSTRING_BITS,
) -> SignedBitstringCheckpoint:
    unsigned = SignedBitstringCheckpoint(
        issuer=issuer,
        epoch=epoch,
        issued_at=issued_at,
        expires_at=expires_at,
        previous_root=previous_root,
        bit_length=bit_length,
        encoded_list=encode_status_list(revoked_indices, bit_length),
    )
    return replace(unsigned, signature=private_key.sign(unsigned.canonical_body()))


def authenticate_checkpoint(checkpoint: SignedBitstringCheckpoint, public_key: Ed25519PublicKey) -> bool:
    try:
        # Validate signed metadata before any status conclusion.
        checkpoint.checkpoint
        if checkpoint.version != 1:
            return False
        public_key.verify(checkpoint.signature, checkpoint.canonical_body())
        # Decode once during authentication to reject malformed or size-confused lists.
        decode_status(checkpoint.encoded_list, checkpoint.bit_length, 0)
    except (InvalidSignature, OSError, ValueError, EOFError, zlib.error):
        return False
    return True


@dataclass(frozen=True)
class BitstringEvidence:
    checkpoint: SignedBitstringCheckpoint
    status_index: int
    offer_digest: bytes


def create_bitstring_evidence(
    checkpoint: SignedBitstringCheckpoint,
    status_index: int,
    offer: EpochOffer,
) -> BitstringEvidence:
    return BitstringEvidence(
        checkpoint=checkpoint,
        status_index=status_index,
        offer_digest=hashlib.sha256(offer.canonical_bytes()).digest(),
    )


def verify_bitstring_evidence(
    evidence: BitstringEvidence,
    public_key: Ed25519PublicKey,
    offer: EpochOffer,
    received_at: datetime,
) -> StatusResult:
    """Check signed status only; VALID does not establish credential possession.

    The public digest detects an unchanged response used with a different offer.
    A holder can recompute it, so authenticated encounter binding is a wallet
    responsibility. Inputs are typed objects, not an untrusted wire parser.
    """

    if received_at.tzinfo is None:
        raise ValueError("receipt time must be timezone-aware")
    if received_at < offer.verifier_time:
        return StatusResult.REJECTED_EVIDENCE
    if received_at > offer.expires_at:
        return StatusResult.OFFER_EXPIRED
    if offer.version != 1 or "bitstring-ed25519-v1" not in offer.proof_suites:
        return StatusResult.REJECTED_EVIDENCE
    if not authenticate_checkpoint(evidence.checkpoint, public_key):
        return StatusResult.REJECTED_EVIDENCE
    checkpoint = evidence.checkpoint.checkpoint
    if checkpoint.identity not in offer.acceptable:
        return StatusResult.NO_COMMON_EPOCH
    if not offer.policy.accepts(checkpoint, received_at):
        return StatusResult.UNKNOWN_STALE
    if evidence.offer_digest != hashlib.sha256(offer.canonical_bytes()).digest():
        return StatusResult.REJECTED_EVIDENCE
    try:
        revoked = decode_status(
            evidence.checkpoint.encoded_list,
            evidence.checkpoint.bit_length,
            evidence.status_index,
        )
    except (OSError, ValueError):
        return StatusResult.REJECTED_EVIDENCE
    return StatusResult.REVOKED if revoked else StatusResult.VALID
