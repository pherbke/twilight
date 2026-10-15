"""Experimental typed pre-offer admission; not a wire parser or production wallet."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from twilight.bitstring import SignedBitstringCheckpoint
from twilight.model import EpochOffer
from twilight.presentation import encoded, sign_offer


@dataclass(frozen=True)
class PortablePolicy:
    issuer: str
    purpose: str
    operator_key: bytes
    minimum_epoch: int = 0
    max_candidates: int = 24
    max_total_bytes: int = 65536
    verifier_error: timedelta = timedelta(0)
    approval_error: timedelta = timedelta(0)

    def __post_init__(self):
        if not self.issuer or not self.purpose or len(self.operator_key) != 32:
            raise ValueError("invalid installed trust policy")
        if self.minimum_epoch < 0 or self.max_candidates <= 0 or self.max_total_bytes <= 0:
            raise ValueError("invalid admission limits")
        if self.verifier_error < timedelta(0) or self.approval_error < timedelta(0):
            raise ValueError("negative clock error")

    @property
    def context(self):
        fields = [self.issuer, self.purpose, self.operator_key.hex(), self.minimum_epoch,
                  self.max_candidates, self.max_total_bytes,
                  self.verifier_error // timedelta(microseconds=1),
                  self.approval_error // timedelta(microseconds=1)]
        return "twilight-portable-admission-v1:" + hashlib.sha256(encoded(fields)).hexdigest()


@dataclass(frozen=True)
class Approval:
    identity: tuple[str, int, str]
    policy_context: str
    valid_from: datetime
    valid_until: datetime
    signature: bytes = b""

    def body(self):
        if self.valid_from.tzinfo is None or self.valid_until.tzinfo is None:
            raise ValueError("approval times must be timezone-aware")
        if self.valid_from >= self.valid_until:
            raise ValueError("invalid approval lifetime")
        return encoded(["twilight-checkpoint-approval-v1", self.identity,
                        self.policy_context, self.valid_from.isoformat(),
                        self.valid_until.isoformat()])


@dataclass(frozen=True)
class Candidate:
    checkpoint: SignedBitstringCheckpoint
    approval: Approval


def approve(checkpoint, policy, operator_key, valid_from, valid_until):
    approval = Approval(checkpoint.checkpoint.identity, policy.context, valid_from, valid_until)
    return replace(approval, signature=operator_key.sign(approval.body()))


def prepare_offer(candidates, policy, issuer_key, verifier_key, now,
                  freshness, valid_for, challenge):
    """Verify a bounded advertisement, then sign an ordinary exact-identity offer.

    No status conclusion or persistent cache update occurs here. The caller must
    enforce protected-history conflict policy and serialize the later Encounter.
    The ordinary receipt verifier must use policy.verifier_error. Approval expiry
    caps the offer lifetime, so admission cannot outlive its signed authorization.
    """
    if now.tzinfo is None or valid_for <= timedelta(0):
        raise ValueError("invalid offer time")
    if not isinstance(candidates, tuple) or not 0 < len(candidates) <= policy.max_candidates:
        raise ValueError("candidate count exceeds admission budget")
    if sum(len(candidate.checkpoint.canonical_body()) + len(candidate.checkpoint.signature)
           + len(candidate.approval.body()) + len(candidate.approval.signature)
           for candidate in candidates) > policy.max_total_bytes:
        raise ValueError("candidate bytes exceed admission budget")
    operator = Ed25519PublicKey.from_public_bytes(policy.operator_key)
    identities = []
    epochs = {}
    deadline = now + valid_for
    for candidate in candidates:
        checkpoint = candidate.checkpoint
        identity = checkpoint.checkpoint.identity
        approval = candidate.approval
        if checkpoint.version != 1 or identity[0] != policy.issuer or identity[1] < policy.minimum_epoch:
            raise ValueError("checkpoint outside installed policy")
        issuer_key.verify(checkpoint.signature, checkpoint.canonical_body())
        operator.verify(approval.signature, approval.body())
        if approval.identity != identity or approval.policy_context != policy.context:
            raise ValueError("approval does not authorize this checkpoint and policy")
        margin = policy.verifier_error + policy.approval_error
        if approval.valid_from > now - margin or now + margin >= approval.valid_until:
            raise ValueError("approval outside conservative validity interval")
        if identity[1] in epochs and epochs[identity[1]] != identity[2]:
            raise ValueError("conflicting candidate digests")
        epochs[identity[1]] = identity[2]
        if identity not in identities:
            identities.append(identity)
        deadline = min(deadline, approval.valid_until - policy.approval_error)
    if deadline <= now + policy.verifier_error:
        raise ValueError("no remaining conservative offer lifetime")
    offer = EpochOffer(policy.issuer, tuple(identities), now, freshness,
                       deadline - now, challenge, policy.context,
                       ("bitstring-ed25519-v1",))
    return sign_offer(offer, verifier_key)
