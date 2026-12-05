import Std

/-!
# A previously authenticated revocation after status-list expiry

Decision-level example based on MATTR's mDocs Verifier Mobile SDK guide:
https://learn.mattr.global/docs/verification/in-person-revocation-status-check#offline-behavior
The guide specifies Unknown after expiry without a successful refresh. This
file models that documented status result; it does not run the SDK or infer
its restart, on-disk retention, application access, or access-control behavior.

Assume the same issuer, registry and stable assignments A/B/C, no index reuse,
truthful authenticated status and irreversible revocation. Each mDoc is still
within its own validity period and otherwise verifies, including the binding
to its assignment. There is no suspension, reinstatement or new credential.
While a complete list was current, it marked A/B revoked and C valid, and
only A was presented. At the return visit the list has expired, refresh has
failed, and the offline reader has no usable positive status evidence. Service
records, where considered, were lawfully made **before expiry** and have been
authentically restored. These hypothetical service policies use the same list.
-/
namespace CacheExpiry

inductive Slot where | a | b | c deriving DecidableEq, Repr
inductive ReturnStatus where | unknown deriving DecidableEq, Repr
inductive Decision where | denyRevoked | defer deriving DecidableEq, Repr
inductive Retention where | none | presentedOnly | allTerminal deriving DecidableEq

/-- MATTR's documented result in this one expiry/offline branch. -/
def expiredStatus (_ : Slot) : ReturnStatus := .unknown

/-- True means that a permanent revocation was authenticated at the earlier,
then-current checkpoint. The old clear bit for C is not a permanent fact. -/
def previouslyRevoked : Slot → Bool
  | .a | .b => true
  | .c => false

def savedTerminal : Retention → Slot → Bool
  | .none, _ => false
  | .presentedOnly, q => decide (q = .a) && previouslyRevoked q
  | .allTerminal, q => previouslyRevoked q

/-- The service may deny on a restored terminal fact. With only Unknown
left, it defers. The scope has no operation to turn Unknown into a grant. -/
def decideService (status : ReturnStatus) (terminal : Bool) : Decision :=
  match status, terminal with
  | .unknown, true => .denyRevoked
  | .unknown, false => .defer

def atReturn (policy : Retention) (q : Slot) : Decision :=
  decideService (expiredStatus q) (savedTerminal policy q)

def abc {α : Type} (outcome : Slot → α) : List α := [outcome .a, outcome .b, outcome .c]

theorem three_outcomes :
    abc expiredStatus = [.unknown, .unknown, .unknown] ∧
    abc (atReturn .none) = [.defer, .defer, .defer] ∧
    abc (atReturn .presentedOnly) = [.denyRevoked, .defer, .defer] ∧
    abc (atReturn .allTerminal) = [.denyRevoked, .denyRevoked, .defer] := by decide

/-- Real status after expiry. Two possible histories share every old input,
but a later revocation of C is visible to neither offline reader. -/
def revokedNow (cRevokedSinceExpiry : Bool) : Slot → Bool
  | .a | .b => true
  | .c => cRevokedSinceExpiry

theorem denial_is_sound (policy : Retention) (q : Slot) (change : Bool) :
    atReturn policy q = .denyRevoked → revokedNow change q = true := by
  cases policy <;> cases q <;> cases change <;> decide

/-- Even retaining every old terminal mark cannot classify C exactly.
For C the two current states give the classifier precisely the same inputs.
No newer information about C reaches the reader. -/
theorem c_has_no_exact_status_classifier
    (read : ReturnStatus → Bool → Bool) :
    ¬ (∀ change, read (expiredStatus .c) (savedTerminal .allTerminal .c) =
        revokedNow change .c) := by
  intro correct
  have different : false = true := (correct false).symm.trans (correct true)
  cases different

#print axioms three_outcomes
#print axioms denial_is_sound
#print axioms c_has_no_exact_status_classifier

end CacheExpiry
