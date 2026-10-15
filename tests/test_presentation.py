from dataclasses import replace
from datetime import datetime,timedelta,timezone
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from twilight.presentation import *
from twilight.bitstring import issue_bitstring_checkpoint
from twilight.model import EpochOffer,FreshnessPolicy

class AuthenticatedPresentation(unittest.TestCase):
    def setUp(self):
        self.i=Ed25519PrivateKey.generate();self.h=Ed25519PrivateKey.generate();self.v=Ed25519PrivateKey.generate()
        self.t=datetime(2026,1,2,tzinfo=timezone.utc)
        self.cp=issue_bitstring_checkpoint(self.i,issuer='issuer',epoch=1,issued_at=self.t-timedelta(hours=1),expires_at=self.t+timedelta(days=1),revoked_indices={7})
        self.c=issue_credential(self.i,issuer='issuer',holder_key=public_bytes(self.h.public_key()),status_index=6,valid_from=self.t-timedelta(days=1),valid_until=self.t+timedelta(days=1))
        self.o=EpochOffer('issuer',(self.cp.checkpoint.identity,),self.t,FreshnessPolicy(timedelta(hours=2)),timedelta(minutes=2),b'a'*32,'test',('bitstring-ed25519-v1',))
        self.so=sign_offer(self.o,self.v)
        self.p=present(self.so,self.v.public_key(),self.c,self.cp,self.h)
    def check(self,p=None,so=None,t=None,**kw):
        return Encounter(so or self.so,**kw).verify(p or self.p,self.i.public_key(),self.v.public_key(),t or self.t)
    def test_valid_and_single_use(self):
        e=Encounter(self.so)
        self.assertEqual(e.verify(self.p,self.i.public_key(),self.v.public_key(),self.t),'VALID')
        self.assertEqual(e.verify(self.p,self.i.public_key(),self.v.public_key(),self.t),'REJECTED_EVIDENCE')
    def test_authenticated_revocation(self):
        c=issue_credential(self.i,issuer='issuer',holder_key=self.c.holder_key,status_index=7,valid_from=self.c.valid_from,valid_until=self.c.valid_until)
        p=present(self.so,self.v.public_key(),c,self.cp,self.h)
        self.assertEqual(self.check(p),'REVOKED')
    def test_wrong_index_is_not_revocation(self):
        p=replace(self.p,evidence=replace(self.p.evidence,status_index=7))
        self.assertEqual(self.check(p),'REJECTED_EVIDENCE')
    def test_credential_tamper(self):
        self.assertEqual(self.check(replace(self.p,credential=replace(self.c,status_index=7))),'REJECTED_EVIDENCE')
    def test_replay_new_challenge_even_recomputed_digest(self):
        so=sign_offer(replace(self.o,challenge=b'b'*32),self.v)
        p=replace(self.p,evidence=create_bitstring_evidence(self.cp,6,so.offer))
        self.assertEqual(self.check(p,so),'REJECTED_EVIDENCE')
    def test_changed_policy(self):
        so=sign_offer(replace(self.o,context='different-purpose'),self.v)
        self.assertEqual(self.check(so=so),'REJECTED_EVIDENCE')
    def test_forged_offer(self):
        self.assertEqual(self.check(so=replace(self.so,signature=b'x'*64)),'REJECTED_EVIDENCE')
    def test_wrong_holder(self):
        self.assertEqual(self.check(replace(self.p,signature=self.v.sign(self.p.binding(self.o)))),'REJECTED_EVIDENCE')
    def test_unoffered_checkpoint(self):
        so=sign_offer(replace(self.o,acceptable=()),self.v)
        p=present(so,self.v.public_key(),self.c,self.cp,self.h)
        self.assertEqual(self.check(p,so),'NO_COMMON_EPOCH')
    def test_stale_and_offer_expiry(self):
        so=sign_offer(replace(self.o,policy=FreshnessPolicy(timedelta(minutes=30))),self.v)
        p=present(so,self.v.public_key(),self.c,self.cp,self.h)
        self.assertEqual(self.check(p,so),'UNKNOWN_STALE')
        self.assertEqual(self.check(t=self.t+timedelta(minutes=3)),'OFFER_EXPIRED')
    def test_clock_margin(self):
        self.assertEqual(self.check(issuer_error=timedelta(hours=2)),'UNKNOWN_STALE')
        self.assertEqual(self.check(verifier_error=timedelta(minutes=3)),'OFFER_EXPIRED')
    def test_resource_budget(self):
        self.assertEqual(self.check(max_decoded_bytes=100),'RESOURCE_DEFERRED')
        self.assertEqual(self.check(max_body_bytes=100),'RESOURCE_DEFERRED')
    def test_wrong_issuer(self):
        c=issue_credential(self.i,issuer='other',holder_key=self.c.holder_key,status_index=6,valid_from=self.c.valid_from,valid_until=self.c.valid_until)
        p=present(self.so,self.v.public_key(),c,self.cp,self.h)
        self.assertEqual(self.check(p),'REJECTED_EVIDENCE')
    def test_expired_credential(self):
        c=issue_credential(self.i,issuer='issuer',holder_key=self.c.holder_key,status_index=6,valid_from=self.c.valid_from,valid_until=self.t-timedelta(seconds=1))
        p=present(self.so,self.v.public_key(),c,self.cp,self.h)
        self.assertEqual(self.check(p),'REJECTED_EVIDENCE')
