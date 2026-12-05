"""Boundary for a privacy-preserving non-revocation proof implementation."""

from typing import Protocol

from .model import Checkpoint, EpochOffer


class StatusProofSystem(Protocol):
    def prove(self, credential_secret: bytes, checkpoint: Checkpoint, offer: EpochOffer) -> bytes: ...

    def verify(self, proof: bytes, checkpoint: Checkpoint, offer: EpochOffer) -> bool: ...


# Twilight adapters bind the proof to the checkpoint and canonical full offer.
# Concrete ZK systems are adapters, not part of the agreement algorithm.
