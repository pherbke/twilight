import Std

/-! Local service decisions after the receipt checks. An authenticated
assignment names one permanent issuer/index binding (one registry per issuer).
The same verifier carries its memory forward through every encounter. -/
namespace TwilightDenial

structure Assignment where
  issuer : Nat
  index : Nat
  deriving DecidableEq, Repr

inductive Observation where
  | valid (key : Assignment) (epoch : Nat)
  | revoked (key : Assignment) (epoch : Nat)
  | unverified
  deriving DecidableEq, Repr

inductive Decision where
  | allow | denyRevoked | denyRemembered | defer
  deriving DecidableEq, Repr

abbrev Memory := List Assignment

/-- Only an authenticated negative observation can add an assignment. -/
def remember (memory : Memory) : Observation → Memory
  | .revoked key _ => memory.insert key
  | _ => memory

def decideAccess (memory : Memory) : Observation → Decision
  | .valid key _ => if key ∈ memory then .denyRemembered else .allow
  | .revoked _ _ => .denyRevoked
  | .unverified => .defer

def after (memory : Memory) (history : List Observation) : Memory :=
  history.foldl remember memory

/-- An assignment appears exactly when it was already known or a receipt
authenticated its revocation somewhere in this finite history. -/
theorem remembered_iff (key : Assignment) (memory : Memory) (history : List Observation) :
    key ∈ after memory history ↔
      key ∈ memory ∨ ∃ epoch, Observation.revoked key epoch ∈ history := by
  induction history generalizing memory with
  | nil => simp [after]
  | cons obs rest ih =>
    change (key ∈ after (remember memory obs) rest) ↔ _
    rw [ih]
    cases obs <;> simp [remember, or_assoc, or_left_comm, exists_or]

/-- Even a later authenticated positive at an older eligible epoch is denied,
whatever observations occurred in between and whatever the initial memory. -/
theorem no_reauthorization (key : Assignment) (memory : Memory) (history : List Observation)
    (revokedEpoch presentedEpoch : Nat) :
    decideAccess (after (remember memory (.revoked key revokedEpoch)) history)
      (.valid key presentedEpoch) = .denyRemembered := by
  have known := (remembered_iff key (remember memory (.revoked key revokedEpoch)) history).2
    (Or.inl (by simp [remember]))
  simp [decideAccess, known]

/-- Revocations of other assignments cannot prevent an authenticated positive
for a control whose own assignment was never recorded. -/
theorem valid_control_allowed (key : Assignment) (memory : Memory) (history : List Observation)
    (epoch : Nat) (initial : key ∉ memory)
    (unrevoked : ∀ e, Observation.revoked key e ∉ history) :
    decideAccess (after memory history) (.valid key epoch) = .allow := by
  have clear : key ∉ after memory history := by
    intro stored
    rcases (remembered_iff key memory history).1 stored with h | ⟨e, h⟩
    · exact initial h
    · exact unrevoked e h
  simp [decideAccess, clear]

/-- After a restart, equality of denial-set membership suffices for every
future decision, even if restoration changes the list order or duplicates. -/
theorem restored_decisions (saved restored : Memory)
    (same : ∀ key, key ∈ restored ↔ key ∈ saved)
    (future : List Observation) (next : Observation) :
    decideAccess (after restored future) next = decideAccess (after saved future) next := by
  cases next with
  | unverified => rfl
  | revoked _ _ => rfl
  | valid key epoch =>
    have membership : key ∈ after restored future ↔ key ∈ after saved future := by
      rw [remembered_iff, remembered_iff, same key]
    by_cases known : key ∈ after restored future
    · simp [decideAccess, known, membership.mp known]
    · have absent : key ∉ after saved future := fun h => known (membership.mpr h)
      simp [decideAccess, known, absent]

#print axioms restored_decisions
#print axioms remembered_iff
#print axioms no_reauthorization
#print axioms valid_control_allowed
end TwilightDenial
