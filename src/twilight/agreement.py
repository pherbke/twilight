"""Fail-closed offline epoch agreement."""

from datetime import datetime
from typing import Callable, Iterable

from .model import Agreement, Checkpoint, Decision, EpochOffer


def agree_epoch(
    holder_checkpoints: Iterable[Checkpoint],
    verifier_offer: EpochOffer,
    now: datetime,
    *,
    evidence_ready: Callable[[Checkpoint], bool] | None = None,
) -> Agreement:
    """Select the newest exact checkpoint shared by the two offline devices.

    Agreement is on issuer, epoch *and root*. Equal epoch numbers with different
    roots are never treated as compatible. Pass the full authenticated window
    so that conflicts remain visible before readiness filtering. The local
    callback reports usable evidence for each fresh common checkpoint, not a
    remote attestation. If omitted, callers assert all supplied checkpoints
    have usable evidence (legacy contract). Callback exceptions propagate;
    readiness may change before proof construction and must be handled there.
    """

    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if now < verifier_offer.verifier_time:
        raise ValueError("response time cannot precede verifier offer time")
    if now > verifier_offer.expires_at:
        return Agreement(Decision.OFFER_EXPIRED, reason="response arrived after the offer lifetime")

    holder_window = tuple(holder_checkpoints)

    # A signed same-epoch split view is a consistency failure, not a value to
    # resolve with a lexical root tie-break.  Check both authenticated inputs
    # before attempting intersection so that a non-common branch is not hidden.
    roots_by_epoch: dict[tuple[str, int], set[str]] = {}
    for issuer, epoch, root in verifier_offer.acceptable:
        roots_by_epoch.setdefault((issuer, epoch), set()).add(root)
    for checkpoint in holder_window:
        roots_by_epoch.setdefault((checkpoint.issuer, checkpoint.epoch), set()).add(checkpoint.root)
    if any(len(roots) > 1 for roots in roots_by_epoch.values()):
        return Agreement(Decision.FORK_DETECTED, reason="multiple roots observed for one issuer and epoch")

    acceptable = set(verifier_offer.acceptable)
    common = [c for c in holder_window if c.identity in acceptable]
    if not common:
        return Agreement(Decision.NO_COMMON_EPOCH, reason="no identical issuer/epoch/root tuple")

    fresh = [c for c in common if verifier_offer.policy.accepts(c, now)]
    if not fresh:
        return Agreement(Decision.UNKNOWN_STALE, reason="all common checkpoints violate freshness policy")

    ready = fresh if evidence_ready is None else [c for c in fresh if evidence_ready(c)]
    if not ready:
        return Agreement(Decision.MISSING_WITNESS, reason="no fresh common checkpoint has usable local evidence")

    selected = max(ready, key=lambda c: (c.epoch, c.issued_at))
    return Agreement(Decision.AGREED, checkpoint=selected)
