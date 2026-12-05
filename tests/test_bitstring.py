import base64
import hashlib
import os
import sys
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from twilight import (  # noqa: E402
    EpochOffer,
    FreshnessPolicy,
    StatusResult,
    agree_epoch,
    create_bitstring_evidence,
    decode_status,
    issue_bitstring_checkpoint,
    verify_bitstring_evidence,
)


NOW = datetime(2026, 8, 28, 12, 0, tzinfo=timezone.utc)
ISSUER = "did:example:bitstring-issuer"


class BitstringAdapterTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.public_key = self.private_key.public_key()

    def checkpoint(self, epoch: int, revoked: set[int], previous_root: str | None = None):
        return issue_bitstring_checkpoint(
            self.private_key,
            issuer=ISSUER,
            epoch=epoch,
            issued_at=NOW - timedelta(hours=2 - epoch),
            expires_at=NOW + timedelta(days=1),
            revoked_indices=revoked,
            previous_root=previous_root,
        )

    def offer(self, *checkpoints):
        return EpochOffer(
            issuer=ISSUER,
            acceptable=tuple(checkpoint.checkpoint.identity for checkpoint in checkpoints),
            verifier_time=NOW,
            policy=FreshnessPolicy(timedelta(hours=24)),
            valid_for=timedelta(minutes=5),
            challenge=b"v" * 16,
            context="test:gate-4",
            proof_suites=("bitstring-ed25519-v1",),
        )

    def test_complete_agreement_and_clear_status_path(self):
        older = self.checkpoint(1, set())
        newer = self.checkpoint(2, set(), previous_root=older.root)
        offer = self.offer(older, newer)
        agreement = agree_epoch([older.checkpoint, newer.checkpoint], offer, NOW)
        evidence = create_bitstring_evidence(newer, 42, offer)
        self.assertEqual(agreement.checkpoint, newer.checkpoint)
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
            StatusResult.VALID,
        )

    def test_revoked_bit_is_distinct_from_failed_evidence(self):
        checkpoint = self.checkpoint(1, {42})
        offer = self.offer(checkpoint)
        evidence = create_bitstring_evidence(checkpoint, 42, offer)
        self.assertTrue(decode_status(checkpoint.encoded_list, checkpoint.bit_length, 42))
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
            StatusResult.REVOKED,
        )

    def test_signed_payload_tampering_is_rejected(self):
        checkpoint = self.checkpoint(1, set())
        offer = self.offer(checkpoint)
        raw = bytearray(base64.urlsafe_b64decode(checkpoint.encoded_list + "=="))
        raw[-1] ^= 1
        tampered = replace(checkpoint, encoded_list=base64.urlsafe_b64encode(raw).rstrip(b"=").decode())
        evidence = create_bitstring_evidence(tampered, 42, offer)
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
            StatusResult.REJECTED_EVIDENCE,
        )

    def test_unchanged_evidence_digest_rejects_changed_offer(self):
        checkpoint = self.checkpoint(1, set())
        original = self.offer(checkpoint)
        changed = replace(original, context="test:gate-5")
        evidence = create_bitstring_evidence(checkpoint, 42, original)
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, changed, NOW),
            StatusResult.REJECTED_EVIDENCE,
        )

    def test_unoffered_checkpoint_and_expired_offer_fail_closed(self):
        checkpoint = self.checkpoint(1, set())
        other = self.checkpoint(2, set(), previous_root=checkpoint.root)
        offer = self.offer(checkpoint)
        evidence = create_bitstring_evidence(other, 42, offer)
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
            StatusResult.NO_COMMON_EPOCH,
        )
        expired = create_bitstring_evidence(checkpoint, 42, offer)
        self.assertEqual(
            verify_bitstring_evidence(expired, self.public_key, offer, NOW + timedelta(minutes=6)),
            StatusResult.OFFER_EXPIRED,
        )

    def test_receipt_before_offer_is_rejected(self):
        checkpoint = self.checkpoint(1, set())
        offer = self.offer(checkpoint)
        evidence = create_bitstring_evidence(checkpoint, 42, offer)
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, offer, NOW - timedelta(seconds=1)),
            StatusResult.REJECTED_EVIDENCE,
        )

    def test_unsupported_offer_version_or_suite_is_rejected(self):
        checkpoint = self.checkpoint(1, set())
        for offer in (
            replace(self.offer(checkpoint), version=2),
            replace(self.offer(checkpoint), proof_suites=("other-suite",)),
        ):
            with self.subTest(offer=offer):
                evidence = create_bitstring_evidence(checkpoint, 42, offer)
                self.assertEqual(
                    verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
                    StatusResult.REJECTED_EVIDENCE,
                )

    def test_signed_invalid_metadata_and_version_fail_closed(self):
        checkpoint = self.checkpoint(1, set())
        offer = self.offer(checkpoint)
        for invalid in (
            replace(checkpoint, issued_at=NOW, expires_at=NOW),
            replace(checkpoint, version=2),
        ):
            with self.subTest(checkpoint=invalid):
                signed = replace(invalid, signature=self.private_key.sign(invalid.canonical_body()))
                evidence = create_bitstring_evidence(signed, 42, offer)
                self.assertEqual(
                    verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
                    StatusResult.REJECTED_EVIDENCE,
                )

    def test_signed_truncated_gzip_fails_closed(self):
        checkpoint = self.checkpoint(1, set())
        offer = self.offer(checkpoint)
        truncated = replace(checkpoint, encoded_list=base64.urlsafe_b64encode(b"\x1f\x8b").decode())
        signed = replace(truncated, signature=self.private_key.sign(truncated.canonical_body()))
        evidence = create_bitstring_evidence(signed, 42, offer)
        self.assertEqual(
            verify_bitstring_evidence(evidence, self.public_key, offer, NOW),
            StatusResult.REJECTED_EVIDENCE,
        )

    def test_public_digest_can_be_recomputed_without_holder_authentication(self):
        # This is a documented boundary, not cross-offer replay protection.
        checkpoint = self.checkpoint(1, set())
        original = self.offer(checkpoint)
        changed = replace(original, challenge=b"w" * 16, context="test:gate-5")
        evidence = create_bitstring_evidence(checkpoint, 42, original)
        rebound = replace(evidence, offer_digest=hashlib.sha256(changed.canonical_bytes()).digest())
        self.assertEqual(
            verify_bitstring_evidence(rebound, self.public_key, changed, NOW),
            StatusResult.VALID,
        )


if __name__ == "__main__":
    unittest.main()
