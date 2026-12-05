"""Protocol data types and a deterministic reference wire encoding."""

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum


class Decision(str, Enum):
    AGREED = "AGREED"
    NO_COMMON_EPOCH = "NO_COMMON_EPOCH"
    UNKNOWN_STALE = "UNKNOWN_STALE"
    MISSING_WITNESS = "MISSING_WITNESS"
    OFFER_EXPIRED = "OFFER_EXPIRED"
    FORK_DETECTED = "FORK_DETECTED"


@dataclass(frozen=True, order=True)
class Checkpoint:
    issuer: str
    epoch: int
    root: str
    issued_at: datetime
    expires_at: datetime
    previous_root: str | None = None

    def __post_init__(self) -> None:
        if self.epoch < 0 or not self.issuer or not self.root:
            raise ValueError("checkpoint fields are invalid")
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("checkpoint times must be timezone-aware")
        if self.expires_at <= self.issued_at:
            raise ValueError("checkpoint must expire after issuance")

    @property
    def identity(self) -> tuple[str, int, str]:
        return self.issuer, self.epoch, self.root


@dataclass(frozen=True)
class FreshnessPolicy:
    max_age: timedelta

    def __post_init__(self) -> None:
        if self.max_age <= timedelta(0):
            raise ValueError("maximum age must be positive")

    def accepts(self, checkpoint: Checkpoint, now: datetime) -> bool:
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        return checkpoint.issued_at <= now <= checkpoint.expires_at and now - checkpoint.issued_at <= self.max_age


@dataclass(frozen=True)
class EpochOffer:
    issuer: str
    acceptable: tuple[tuple[str, int, str], ...]
    verifier_time: datetime
    policy: FreshnessPolicy
    valid_for: timedelta
    challenge: bytes
    context: str
    proof_suites: tuple[str, ...]
    version: int = 1

    def __post_init__(self) -> None:
        if not self.issuer or not self.context or self.version < 1:
            raise ValueError("offer domain fields are invalid")
        if self.verifier_time.tzinfo is None:
            raise ValueError("verifier time must be timezone-aware")
        if self.valid_for <= timedelta(0):
            raise ValueError("offer lifetime must be positive")
        if len(self.challenge) < 16:
            raise ValueError("offline challenge must contain at least 128 bits")
        if not self.proof_suites or any(not suite for suite in self.proof_suites):
            raise ValueError("at least one proof suite is required")
        if any(identity[0] != self.issuer for identity in self.acceptable):
            raise ValueError("one offer must be scoped to one issuer")

    @property
    def expires_at(self) -> datetime:
        return self.verifier_time + self.valid_for

    def canonical_bytes(self) -> bytes:
        """Encode every policy-relevant field for hashing and size measurement."""

        payload = {
            "acceptable": self.acceptable,
            "challenge": self.challenge.hex(),
            "context": self.context,
            "issuer": self.issuer,
            "max_age_us": round(self.policy.max_age.total_seconds() * 1_000_000),
            "proof_suites": self.proof_suites,
            "valid_for_us": round(self.valid_for.total_seconds() * 1_000_000),
            "verifier_time": self.verifier_time.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            "version": self.version,
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()


@dataclass(frozen=True)
class Agreement:
    decision: Decision
    checkpoint: Checkpoint | None = None
    reason: str = ""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
