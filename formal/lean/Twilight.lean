import Std

/-!
Twilight: a bounded formalization of the consecutive-history model.
Integer times represent exact ticks. Epochs may be negative relative to encounter.
This file does not model signatures, hashing, circuits, Python refinement, or ZK.
-/
namespace Twilight

/-- Newest epoch present in both suffix histories, if their lower bounds allow it. -/
def candidate (h v : Int) : Int := if h ≤ v then h else v

/-- Holder/verifier retain k roots; holder retains evidence for its newest m epochs.
    Encounter epoch/time is zero and an epoch is issued at its integer time. -/
def Eligible (h v k m age e : Int) : Prop :=
  h - k + 1 ≤ e ∧ e ≤ h ∧
  v - k + 1 ≤ e ∧ e ≤ v ∧
  h - m + 1 ≤ e ∧ -e ≤ age

instance (h v k m age e : Int) : Decidable (Eligible h v k m age e) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _))

def select (h v k m age : Int) : Option Int :=
  let c := candidate h v
  if Eligible h v k m age c then some c else none

theorem candidate_le_holder (h v : Int) : candidate h v ≤ h := by
  unfold candidate
  split <;> omega

theorem candidate_le_verifier (h v : Int) : candidate h v ≤ v := by
  unfold candidate
  split <;> omega

theorem common_le_candidate (h v e : Int) (hh : e ≤ h) (hv : e ≤ v) :
    e ≤ candidate h v := by
  unfold candidate
  split <;> omega

/-- The newest common epoch is eligible iff any epoch is eligible.
    This relies on consecutive newest-m evidence, not arbitrary witness gaps. -/
theorem candidate_eligible_iff_exists (h v k m age : Int) :
    Eligible h v k m age (candidate h v) ↔ ∃ e, Eligible h v k m age e := by
  constructor
  · intro hc
    exact ⟨candidate h v, hc⟩
  · rintro ⟨e, he⟩
    have hcH := candidate_le_holder h v
    have hcV := candidate_le_verifier h v
    have heC := common_le_candidate h v e he.2.1 he.2.2.2.1
    unfold Eligible at *
    omega

/-- Successful selection returns an eligible epoch, including its witness and age. -/
theorem select_sound (h v k m age e : Int) (hs : select h v k m age = some e) :
    Eligible h v k m age e := by
  dsimp [select] at hs
  split at hs
  · rename_i hc
    cases hs
    exact hc
  · contradiction

/-- No eligible alternative is lost by the closed-form selector. -/
theorem select_complete (h v k m age : Int) (he : ∃ e, Eligible h v k m age e) :
    select h v k m age = some (candidate h v) := by
  have hc := (candidate_eligible_iff_exists h v k m age).mpr he
  simp [select, hc]

/-- The returned epoch is maximal among eligible epochs. -/
theorem select_newest (h v k m age e other : Int)
    (hs : select h v k m age = some e) (ho : Eligible h v k m age other) :
    other ≤ e := by
  have hc := common_le_candidate h v other ho.2.1 ho.2.2.2.1
  dsimp [select] at hs
  split at hs
  · cases hs
    exact hc
  · contradiction

/-- Retaining more evidence cannot lose a previously eligible epoch. -/
theorem evidence_monotone (h v k m m' age e : Int)
    (hm : m ≤ m') (he : Eligible h v k m age e) : Eligible h v k m' age e := by
  unfold Eligible at *
  omega

/-- More retained roots, at fixed freshness/evidence, cannot lose eligibility. -/
theorem roots_monotone (h v k k' m age e : Int)
    (hk : k ≤ k') (he : Eligible h v k m age e) : Eligible h v k' m age e := by
  unfold Eligible at *
  omega

/-- No amount of retention permits an epoch older than the fixed bound. -/
theorem stale_never_eligible (h v k m age e : Int) (stale : age < -e) :
    ¬ Eligible h v k m age e := by
  unfold Eligible
  omega

/-- Conservative receipt check yields the tighter physical age bound Delta+rho.
    Timestamp truth within rho and receipt clock bound epsilon are assumptions. -/
theorem physical_age_bound
    (receipt actualReceipt issued actualIssued epsilon rho delta : Int)
    (receiptBound : actualReceipt ≤ receipt + epsilon)
    (issuerBound : issued - rho ≤ actualIssued)
    (checkedAge : receipt + epsilon - issued ≤ delta) :
    actualReceipt - actualIssued ≤ delta + rho := by
  omega

/-- Budgeting both clock uncertainties enforces Delta as a physical-age limit. -/
theorem physical_age_budget
    (receipt actualReceipt issued actualIssued epsilon rho delta : Int)
    (receiptBound : actualReceipt ≤ receipt + epsilon)
    (issuerBound : issued - rho ≤ actualIssued)
    (checkedAge : receipt - issued + epsilon + rho ≤ delta) :
    actualReceipt - actualIssued ≤ delta := by
  omega

-- Concrete model counterexample: roots alone do not suffice.
example : select (-7) (-10) 24 1 24 = none := by decide
example : select (-7) (-10) 24 4 24 = some (-10) := by decide
example : select (-25) (-25) 24 24 24 = none := by decide

#print axioms candidate_eligible_iff_exists
#print axioms select_sound
#print axioms select_complete
#print axioms select_newest
#print axioms evidence_monotone
#print axioms roots_monotone
#print axioms stale_never_eligible
#print axioms physical_age_bound
#print axioms physical_age_budget
end Twilight
