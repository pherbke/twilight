"""Experimental non-private authenticated presentation profile.

One status registry per issuer; pinned issuer/verifier keys. Typed inputs only.
This is not W3C VC/OpenID interoperability, a private proof, or production wallet.
Original component adapter/timings are unchanged. Never use as a privacy fallback.
"""
from dataclasses import dataclass, replace
from datetime import datetime,timedelta
import hashlib,json,zlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from .model import EpochOffer
from .bitstring import (BitstringEvidence,StatusResult,create_bitstring_evidence,
                        verify_bitstring_evidence,_b64url_decode)

def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

def public_bytes(key):
    return key.public_bytes(Encoding.Raw,PublicFormat.Raw)

@dataclass(frozen=True)
class Credential:
    issuer: str
    holder_key: bytes
    status_index: int
    valid_from: datetime
    valid_until: datetime
    signature: bytes=b''
    def body(self):
        if self.valid_from.tzinfo is None or self.valid_until.tzinfo is None or self.valid_from>=self.valid_until or self.status_index<0:
            raise ValueError('invalid credential fields')
        return encoded(['twilight-experimental-credential-v1',self.issuer,self.holder_key.hex(),self.status_index,
                        self.valid_from.isoformat(),self.valid_until.isoformat()])

def issue_credential(key, **fields):
    c=Credential(**fields)
    return replace(c,signature=key.sign(c.body()))

@dataclass(frozen=True)
class SignedOffer:
    offer: EpochOffer
    signature: bytes

def sign_offer(offer,key):
    return SignedOffer(offer,key.sign(b'twilight-offer-v1\x00'+offer.canonical_bytes()))

@dataclass(frozen=True)
class Presentation:
    credential: Credential
    evidence: BitstringEvidence
    signature: bytes=b''
    def binding(self,offer):
        # JSON frames the complete offer, exact signed checkpoint, and credential.
        return hashlib.sha256(encoded(['twilight-presentation-v1',offer.canonical_bytes().hex(),
            self.evidence.checkpoint.canonical_body().hex(),self.evidence.checkpoint.signature.hex(),
            self.evidence.status_index,self.credential.body().hex(),self.credential.signature.hex()])).digest()

def present(signed_offer,verifier_key,credential,checkpoint,holder_key):
    verifier_key.verify(signed_offer.signature,b'twilight-offer-v1\x00'+signed_offer.offer.canonical_bytes())
    if public_bytes(holder_key.public_key()) != credential.holder_key:
        raise ValueError('holder key does not match credential')
    p=Presentation(credential,create_bitstring_evidence(checkpoint,credential.status_index,signed_offer.offer))
    return replace(p,signature=holder_key.sign(p.binding(signed_offer.offer)))

@dataclass
class Encounter:
    signed_offer: SignedOffer
    consumed: bool=False
    max_body_bytes: int=65536
    max_decoded_bytes: int=16384
    verifier_error: timedelta=timedelta(0)
    issuer_error: timedelta=timedelta(0)
    def verify(self,p,issuer_key,verifier_key,received_at):
        """Consume one accepted or authenticated-revoked response per encounter.

        RESOURCE_DEFERRED is local capacity policy, not authenticated peer inventory.
        Caller serializes access to this in-memory session and supplies trusted time.
        """
        o=self.signed_offer.offer
        try:
            if self.consumed: return 'REJECTED_EVIDENCE'
            if received_at.tzinfo is None or self.verifier_error<timedelta(0) or self.issuer_error<timedelta(0):
                return 'REJECTED_EVIDENCE'
            verifier_key.verify(self.signed_offer.signature,b'twilight-offer-v1\x00'+o.canonical_bytes())
            c=p.credential; cp=p.evidence.checkpoint
            # Bound decoding before the older component's full decompression.
            if len(cp.encoded_list)>self.max_body_bytes or cp.bit_length>self.max_decoded_bytes*8:
                return 'RESOURCE_DEFERRED'
            if len(cp.canonical_body())>self.max_body_bytes: return 'RESOURCE_DEFERRED'
            decoder=zlib.decompressobj(16+zlib.MAX_WBITS)
            raw=decoder.decompress(_b64url_decode(cp.encoded_list),self.max_decoded_bytes+1)
            if len(raw)>self.max_decoded_bytes: return 'RESOURCE_DEFERRED'
            if not decoder.eof or decoder.unused_data or len(raw)*8!=cp.bit_length:
                return 'REJECTED_EVIDENCE'
            issuer_key.verify(c.signature,c.body())
            if c.issuer!=o.issuer or c.issuer!=cp.issuer or c.status_index!=p.evidence.status_index:
                return 'REJECTED_EVIDENCE'
            if not c.valid_from<=received_at-self.verifier_error or received_at+self.verifier_error>c.valid_until:
                return 'REJECTED_EVIDENCE'
            Ed25519PublicKey.from_public_bytes(c.holder_key).verify(p.signature,p.binding(o))
            # Delta is a physical-age budget in this new profile. Old experiments
            # use zero clock errors and retain their original semantics.
            if received_at<o.verifier_time: return 'REJECTED_EVIDENCE'
            if received_at+self.verifier_error>o.expires_at: return 'OFFER_EXPIRED'
            if cp.issued_at>received_at-self.verifier_error-self.issuer_error or received_at+self.verifier_error+self.issuer_error>cp.expires_at:
                return 'UNKNOWN_STALE'
            if received_at-cp.issued_at+self.verifier_error+self.issuer_error>o.policy.max_age:
                return 'UNKNOWN_STALE'
            result=verify_bitstring_evidence(p.evidence,issuer_key,o,received_at).value
            if result in ('VALID','REVOKED'): self.consumed=True
            return result
        except (InvalidSignature,ValueError,TypeError,OverflowError,zlib.error):
            return 'REJECTED_EVIDENCE'
