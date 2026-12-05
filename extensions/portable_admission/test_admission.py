from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from admission import Approval, Candidate, PortablePolicy, approve, prepare_offer
from twilight.bitstring import issue_bitstring_checkpoint
from twilight.model import FreshnessPolicy
from twilight.presentation import Encounter, issue_credential, present, public_bytes, sign_offer


class PortableAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.issuer = Ed25519PrivateKey.generate()
        self.operator = Ed25519PrivateKey.generate()
        self.verifier = Ed25519PrivateKey.generate()
        self.holder = Ed25519PrivateKey.generate()
        self.now = datetime(2026, 1, 2, tzinfo=timezone.utc)
        self.policy = PortablePolicy("issuer", "gate-status", public_bytes(self.operator.public_key()))
        self.checkpoint = self.snapshot(10)
        self.approval = approve(self.checkpoint, self.policy, self.operator,
                                self.now - timedelta(days=1), self.now + timedelta(minutes=5))
        self.candidate = Candidate(self.checkpoint, self.approval)
        self.credential = issue_credential(
            self.issuer, issuer="issuer", holder_key=public_bytes(self.holder.public_key()),
            status_index=6, valid_from=self.now - timedelta(days=1),
            valid_until=self.now + timedelta(days=1))

    def snapshot(self, epoch, **fields):
        arguments = dict(issuer="issuer", epoch=epoch, issued_at=self.now - timedelta(hours=1),
                         expires_at=self.now + timedelta(days=1), revoked_indices={7})
        arguments.update(fields)
        return issue_bitstring_checkpoint(self.issuer, **arguments)

    def offer(self, candidates=None, policy=None, **fields):
        arguments = dict(now=self.now, freshness=FreshnessPolicy(timedelta(hours=2)),
                         valid_for=timedelta(minutes=2), challenge=b"a" * 32)
        arguments.update(fields)
        return prepare_offer(candidates if candidates is not None else (self.candidate,),
                             policy or self.policy, self.issuer.public_key(), self.verifier,
                             **arguments)

    def verify(self, offer, checkpoint=None, credential=None, received_at=None, **fields):
        presentation = present(offer, self.verifier.public_key(), credential or self.credential,
                               checkpoint or self.checkpoint, self.holder)
        return Encounter(offer, **fields).verify(presentation, self.issuer.public_key(),
                                                 self.verifier.public_key(), received_at or self.now)

    def test_new_identity_without_verifier_cache_completes(self):
        self.assertEqual(self.verify(self.offer()), "VALID")

    def test_issuer_signature_alone_does_not_authorize(self):
        forged = replace(self.approval, signature=self.issuer.sign(self.approval.body()))
        with self.assertRaises(InvalidSignature):
            self.offer((Candidate(self.checkpoint, forged),))

    def test_certificate_cannot_move_to_new_checkpoint(self):
        with self.assertRaises(ValueError):
            self.offer((Candidate(self.snapshot(11), self.approval),))

    def test_wrong_operator(self):
        policy = replace(self.policy, operator_key=public_bytes(self.issuer.public_key()))
        with self.assertRaises(InvalidSignature):
            self.offer(policy=policy)

    def test_policy_context_is_bound(self):
        with self.assertRaises(ValueError):
            self.offer(policy=replace(self.policy, purpose="another-purpose"))

    def test_tampered_checkpoint_signature(self):
        checkpoint = replace(self.checkpoint, signature=b"x" * 64)
        with self.assertRaises(InvalidSignature):
            self.offer((Candidate(checkpoint, self.approval),))

    def test_expired_and_future_approval(self):
        for begin, end in [(self.now - timedelta(hours=1), self.now),
                           (self.now + timedelta(seconds=1), self.now + timedelta(hours=1))]:
            approval = approve(self.checkpoint, self.policy, self.operator, begin, end)
            with self.assertRaises(ValueError):
                self.offer((Candidate(self.checkpoint, approval),))

    def test_approval_expiry_caps_response_lifetime(self):
        offer = self.offer(valid_for=timedelta(hours=1))
        self.assertEqual(offer.offer.expires_at, self.approval.valid_until)
        self.assertEqual(self.verify(offer, received_at=self.now + timedelta(minutes=6)), "OFFER_EXPIRED")

    def test_approval_clock_margins(self):
        policy = replace(self.policy, verifier_error=timedelta(seconds=2),
                         approval_error=timedelta(seconds=3))
        approval = approve(self.checkpoint, policy, self.operator,
                           self.now - timedelta(hours=1), self.now + timedelta(seconds=10))
        offer = self.offer((Candidate(self.checkpoint, approval),), policy, valid_for=timedelta(hours=1))
        self.assertEqual(self.verify(offer, received_at=self.now + timedelta(seconds=6),
                                     verifier_error=policy.verifier_error), "OFFER_EXPIRED")

    def test_freshness_still_rechecked(self):
        offer = self.offer(freshness=FreshnessPolicy(timedelta(minutes=30)))
        self.assertEqual(self.verify(offer), "UNKNOWN_STALE")

    def test_offer_and_policy_replay_rejected(self):
        original = self.offer()
        presentation = present(original, self.verifier.public_key(), self.credential,
                               self.checkpoint, self.holder)
        for field in [dict(challenge=b"b" * 32), dict(context="other-mode")]:
            changed = sign_offer(replace(original.offer, **field), self.verifier)
            self.assertEqual(Encounter(changed).verify(presentation, self.issuer.public_key(),
                                                       self.verifier.public_key(), self.now),
                             "REJECTED_EVIDENCE")

    def test_revocation_requires_authenticated_negative_status(self):
        credential = issue_credential(self.issuer, issuer="issuer", holder_key=self.credential.holder_key,
                                      status_index=7, valid_from=self.credential.valid_from,
                                      valid_until=self.credential.valid_until)
        self.assertEqual(self.verify(self.offer(), credential=credential), "REVOKED")

    def test_candidate_count_and_byte_budgets(self):
        for candidates, policy in [((), self.policy), ((self.candidate,) * 25, self.policy),
                                   ((self.candidate,), replace(self.policy, max_total_bytes=10))]:
            with self.assertRaises(ValueError):
                self.offer(candidates, policy)

    def test_epoch_floor_and_issuer_scope(self):
        with self.assertRaises(ValueError):
            self.offer(policy=replace(self.policy, minimum_epoch=11))
        with self.assertRaises(ValueError):
            self.offer(policy=replace(self.policy, issuer="another-issuer"))

    def test_conflicting_candidates_rejected(self):
        alternate = self.snapshot(10, revoked_indices={8})
        approval = approve(alternate, self.policy, self.operator, self.approval.valid_from,
                           self.approval.valid_until)
        with self.assertRaises(ValueError):
            self.offer((self.candidate, Candidate(alternate, approval)))

    def test_duplicate_identity_is_idempotent(self):
        self.assertEqual(len(self.offer((self.candidate, self.candidate)).offer.acceptable), 1)


if __name__ == "__main__":
    unittest.main()
