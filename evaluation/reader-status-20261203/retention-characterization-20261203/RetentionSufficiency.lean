import Std

/-!
# Exact status decisions after an offline restart

Fix one truthful issuer, one authenticated, still-admissible reference
checkpoint, and stable assignment identifiers. Status is at that checkpoint.
Between histories, the checkpoint can have different contents. The same
older authenticated positive evidence is available at the return visit.
`view` includes **all** other usable information for a query after restart,
including any retained state, checkpoint identifiers and additional evidence.
Any candidate for which the bit is already settled can be omitted from the
query domain. This is a semantic test for an exact decision, with no bound
on the computational cost of a possible decoder.
-/
namespace RetentionSufficiency

variable {History Query View : Type}

/-- A classifier that must always tell the reference status cannot defer.
`true` denotes revoked. Credential authentication precedes this comparison. -/
def Exact (view : History → Query → View) (revoked : History → Query → Bool) : Prop :=
  ∃ read : View → Query → Bool, ∀ h q, read (view h q) q = revoked h q

/-- After restart, two histories still compatible with the same query view
must agree about that query's reference bit. -/
def Determines (view : History → Query → View) (revoked : History → Query → Bool) : Prop :=
  ∀ h₁ h₂ q, view h₁ q = view h₂ q → revoked h₁ q = revoked h₂ q

/-- Necessary and sufficient; the reverse direction chooses a representative
history for a realizable view. It need not give an efficient algorithm. -/
theorem exact_iff_determines (view : History → Query → View)
    (revoked : History → Query → Bool) :
    Exact view revoked ↔ Determines view revoked := by
  constructor
  · intro ⟨read, correct⟩ h₁ h₂ q same
    rw [← correct h₁ q, ← correct h₂ q, same]
  · intro determines
    classical
    let read (v : View) (q : Query) : Bool :=
      if witness : ∃ h, view h q = v then revoked (Classical.choose witness) q else false
    refine ⟨read, ?_⟩
    intro h q
    have existsHistory : ∃ other, view other q = view h q := ⟨h, rfl⟩
    change (if witness : ∃ other, view other q = view h q then
      revoked (Classical.choose witness) q else false) = revoked h q
    rw [dite_eq_left existsHistory]
    exact determines _ _ q (Classical.choose_spec existsHistory)

/-- If two compatible histories disagree, any selective classifier that is
right whenever it answers must defer (`none`) on their shared view. -/
theorem ambiguous_forces_deferral (view : History → Query → View)
    (revoked : History → Query → Bool) (read : View → Query → Option Bool)
    (sound : ∀ h q answer, read (view h q) q = some answer → answer = revoked h q)
    (h₁ h₂ : History) (q : Query) (same : view h₁ q = view h₂ q)
    (different : revoked h₁ q ≠ revoked h₂ q) :
    read (view h₁ q) q = none := by
  cases answer : read (view h₁ q) q with
  | none => rfl
  | some bit =>
    have left := sound h₁ q bit answer
    have right := sound h₂ q bit (same ▸ answer)
    exact (different (left.symm.trans right)).elim

/-- When arbitrary revocation patterns are permitted and the restored
encoding is the sole source of information about the newer checkpoint, exact
answers for all assignments require distinct encodings for distinct patterns.
A bit vector, sparse revoked set, or any lossless representation may suffice.
This statement imposes no serialized-size bound on an individual pattern. -/
theorem all_patterns_require_separation (encode : (Query → Bool) → View)
    (correct : Exact (fun bits _ => encode bits) (fun bits q => bits q)) :
    ∀ x y, encode x = encode y → x = y := by
  intro x y same
  funext q
  obtain ⟨read, decodes⟩ := correct
  calc
    x q = read (encode x) q := (decodes x q).symm
    _ = read (encode y) q := congrArg (fun v => read v q) same
    _ = y q := decodes y q

/-- The full authenticated status map meets the exactness specification. -/
theorem full_status_suffices :
    Exact (fun (bits : Query → Bool) _ => bits) (fun bits q => bits q) := by
  exact ⟨fun bits q => bits q, fun _ _ => rfl⟩

inductive Slot where | a | b | c deriving DecidableEq

/-- Before restart only A was presented at the new checkpoint. Both histories
revoke A and keep C valid, and differ only at unseen B. -/
def newer (bRevoked : Bool) : Slot → Bool
  | .a => true
  | .b => bRevoked
  | .c => false

/-- The projection shows only the bit previously recorded for A. This is a
specific restricted input model, not an equality of signed protocol traces. -/
def recordedA (bRevoked : Bool) (_ : Slot) : Bool := newer bRevoked .a

theorem record_for_A_cannot_settle_B (read : Bool → Slot → Option Bool)
    (sound : ∀ h q answer, read (recordedA h q) q = some answer → answer = newer h q) :
    read (recordedA true .b) .b = none := by
  exact ambiguous_forces_deferral recordedA newer read sound true false .b rfl (by decide)

#print axioms exact_iff_determines
#print axioms ambiguous_forces_deferral
#print axioms all_patterns_require_separation
#print axioms full_status_suffices
#print axioms record_for_A_cannot_settle_B

end RetentionSufficiency
