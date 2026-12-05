import os
import hashlib
import sys
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from twilight import (  # noqa: E402
    Checkpoint,
    CheckpointStore,
    Decision,
    EpochOffer,
    EquivocationError,
    FreshnessPolicy,
    GapError,
    RollbackError,
    agree_epoch,
)


NOW = datetime(2026, 8, 27, 12, 0, tzinfo=timezone.utc)


def cp(epoch: int, root: str, age_hours: int = 1, previous: str | None = None) -> Checkpoint:
    issued = NOW - timedelta(hours=age_hours)
    return Checkpoint("did:example:issuer", epoch, root, issued, issued + timedelta(days=2), previous)


def offer(*checkpoints: Checkpoint, lifetime: timedelta = timedelta(minutes=5)) -> EpochOffer:
    return EpochOffer(
        issuer="did:example:issuer",
        acceptable=tuple(checkpoint.identity for checkpoint in checkpoints),
        verifier_time=NOW,
        policy=FreshnessPolicy(timedelta(days=1)),
        valid_for=lifetime,
        challenge=b"x" * 16,
        context="test:door-7",
        proof_suites=("test-proof-v1",),
    )


class AgreementTests(unittest.TestCase):
    def test_selects_newest_exact_common_epoch(self):
        checkpoints = [cp(4, "r4"), cp(5, "r5")]
        result = agree_epoch(checkpoints, offer(*checkpoints), NOW)
        self.assertEqual(result.decision, Decision.AGREED)
        self.assertEqual(result.checkpoint.epoch, 5)

    def test_equal_epoch_different_root_signals_fork(self):
        result = agree_epoch(
            [cp(5, "holder-root")],
            offer(cp(5, "verifier-root")),
            NOW,
        )
        self.assertEqual(result.decision, Decision.FORK_DETECTED)

    def test_stale_common_epoch_is_unknown(self):
        old = cp(3, "r3", age_hours=30)
        stale_offer = EpochOffer(
            issuer=old.issuer,
            acceptable=(old.identity,),
            verifier_time=NOW,
            policy=FreshnessPolicy(timedelta(hours=24)),
            valid_for=timedelta(minutes=5),
            challenge=b"x" * 16,
            context="test:door-7",
            proof_suites=("test-proof-v1",),
        )
        result = agree_epoch([old], stale_offer, NOW)
        self.assertEqual(result.decision, Decision.UNKNOWN_STALE)

    def test_short_challenge_rejected(self):
        with self.assertRaises(ValueError):
            EpochOffer(
                issuer="did:example:issuer",
                acceptable=(),
                verifier_time=NOW,
                policy=FreshnessPolicy(timedelta(days=1)),
                valid_for=timedelta(minutes=5),
                challenge=b"short",
                context="test:door-7",
                proof_suites=("test-proof-v1",),
            )

    def test_expired_offer_is_rejected(self):
        checkpoint = cp(5, "r5")
        result = agree_epoch([checkpoint], offer(checkpoint, lifetime=timedelta(seconds=1)), NOW + timedelta(seconds=2))
        self.assertEqual(result.decision, Decision.OFFER_EXPIRED)

    def test_common_same_epoch_roots_signal_fork(self):
        left = cp(5, "left")
        right = cp(5, "right")
        result = agree_epoch([left, right], offer(left, right), NOW)
        self.assertEqual(result.decision, Decision.FORK_DETECTED)

    def test_noncommon_holder_branch_still_signals_fork(self):
        offered = cp(5, "offered")
        hidden_branch = cp(5, "hidden-branch")
        result = agree_epoch([offered, hidden_branch], offer(offered), NOW)
        self.assertEqual(result.decision, Decision.FORK_DETECTED)

    def test_canonical_offer_binds_policy_and_context(self):
        checkpoint = cp(5, "r5")
        original = offer(checkpoint)
        changed_context = replace(original, context="test:door-8")
        changed_lifetime = replace(original, valid_for=timedelta(minutes=6))
        self.assertNotEqual(original.canonical_bytes(), changed_context.canonical_bytes())
        self.assertNotEqual(original.canonical_bytes(), changed_lifetime.canonical_bytes())
        self.assertNotEqual(
            hashlib.sha256(original.canonical_bytes()).digest(),
            hashlib.sha256(changed_context.canonical_bytes()).digest(),
        )

    def test_offer_cannot_mix_issuers(self):
        foreign = Checkpoint(
            "did:example:other",
            5,
            "r5",
            NOW - timedelta(hours=1),
            NOW + timedelta(days=1),
        )
        with self.assertRaises(ValueError):
            EpochOffer(
                issuer="did:example:issuer",
                acceptable=(foreign.identity,),
                verifier_time=NOW,
                policy=FreshnessPolicy(timedelta(days=1)),
                valid_for=timedelta(minutes=5),
                challenge=b"x" * 16,
                context="test:door-7",
                proof_suites=("test-proof-v1",),
            )


class StoreTests(unittest.TestCase):
    def test_rollback_detected(self):
        store = CheckpointStore()
        store.observe(cp(5, "r5"))
        with self.assertRaises(RollbackError):
            store.observe(cp(4, "r4"))

    def test_same_epoch_equivocation_detected(self):
        store = CheckpointStore()
        store.observe(cp(5, "r5"))
        with self.assertRaises(EquivocationError):
            store.observe(cp(5, "evil"))

    def test_broken_predecessor_detected(self):
        store = CheckpointStore()
        store.observe(cp(4, "r4"))
        with self.assertRaises(EquivocationError):
            store.observe(cp(5, "r5", previous="wrong"))

    def test_gap_requires_explicit_authorization(self):
        store = CheckpointStore()
        store.observe(cp(4, "r4"))
        with self.assertRaises(GapError):
            store.observe(cp(6, "r6", previous="r5"))
        store.observe(cp(6, "r6", previous="r5"), gap_authorized=True)
        self.assertEqual(store.high_water("did:example:issuer"), 6)

    def test_window_eviction_preserves_high_water(self):
        store = CheckpointStore(window_size=2)
        store.observe(cp(4, "r4"))
        store.observe(cp(5, "r5", previous="r4"))
        store.observe(cp(6, "r6", previous="r5"))
        self.assertEqual([checkpoint.epoch for checkpoint in store.checkpoints("did:example:issuer")], [5, 6])
        with self.assertRaises(RollbackError):
            store.observe(cp(4, "r4"))


if __name__ == "__main__":
    unittest.main()
