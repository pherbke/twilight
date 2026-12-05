import Std

/-! Executable list selection over exact identities and arbitrary readiness.
Authenticated admission, canonical metadata binding and cryptographic soundness
are external obligations. This module does not verify the Python implementation.
-/
namespace TwilightExact
structure Checkpoint where
  issuer : Nat
  epoch : Nat
  root : Nat
  issued : Int
  expires : Int
  deriving DecidableEq, Repr

def identity (c : Checkpoint) : Nat × Nat × Nat := (c.issuer, c.epoch, c.root)
structure Offer where
  issuer : Nat
  accepted : List (Nat × Nat × Nat)
  time : Int
  deadline : Int
  age : Int
  deriving Repr

def Active (o : Offer) (now : Int) : Prop := o.time ≤ now ∧ now ≤ o.deadline
instance (o : Offer) (now : Int) : Decidable (Active o now) := inferInstanceAs (Decidable (_ ∧ _))
def Fresh (o : Offer) (now : Int) (c : Checkpoint) : Prop :=
  c.issued ≤ now ∧ now ≤ c.expires ∧ now - c.issued ≤ o.age
instance (o : Offer) (now : Int) (c : Checkpoint) : Decidable (Fresh o now c) := inferInstanceAs (Decidable (_ ∧ _ ∧ _))
def Eligible (o : Offer) (now : Int) (ready : Checkpoint → Bool) (c : Checkpoint) : Prop :=
  c.issuer = o.issuer ∧ identity c ∈ o.accepted ∧ Fresh o now c ∧ ready c = true
instance (o : Offer) (now : Int) (ready : Checkpoint → Bool) (c : Checkpoint) : Decidable (Eligible o now ready c) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _))

/-- Lexicographic order matches the epoch/issuance key of the Python selector. -/
def Before (a b : Checkpoint) : Prop := a.epoch ≤ b.epoch ∧ (a.epoch = b.epoch → a.issued ≤ b.issued)
instance (a b : Checkpoint) : Decidable (Before a b) := inferInstanceAs (Decidable (_ ∧ _))
theorem before_refl (a : Checkpoint) : Before a a := by simp [Before]
theorem before_total (a b : Checkpoint) : Before a b ∨ Before b a := by unfold Before; omega
theorem before_trans (a b c : Checkpoint) (hab : Before a b) (hbc : Before b c) : Before a c := by unfold Before at *; omega

/-- Recursive maximum, not a choice operator or specification oracle. -/
def best : List Checkpoint → Option Checkpoint
  | [] => none
  | c :: cs => match best cs with
    | none => some c
    | some b => if Before b c then some c else some b

theorem best_none (xs : List Checkpoint) : best xs = none ↔ xs = [] := by
  cases xs with
  | nil => simp [best]
  | cons c cs =>
    cases h : best cs with
    | none => simp [best, h]
    | some b => simp [best, h]; split <;> simp_all

theorem best_spec (xs : List Checkpoint) (c : Checkpoint) (h : best xs = some c) :
    c ∈ xs ∧ ∀ x ∈ xs, Before x c := by
  induction xs generalizing c with
  | nil => simp [best] at h
  | cons a xs ih =>
    cases ht : best xs with
    | none =>
      have empty := (best_none xs).mp ht
      subst xs
      simp [best] at h
      subst c
      exact ⟨by simp, by intro x hx; simp at hx; subst x; exact before_refl a⟩
    | some b =>
      have hb := ih b ht
      by_cases hba : Before b a
      · simp [best, ht, hba] at h
        subst c
        refine ⟨by simp, ?_⟩
        intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with hx | hx
        · subst x; exact before_refl a
        · exact before_trans x b a (hb.2 x hx) hba
      · simp [best, ht, hba] at h
        subst c
        have hab : Before a b := (before_total b a).resolve_left hba
        refine ⟨by simp [hb.1], ?_⟩
        intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with hx | hx
        · subst x; exact hab
        · exact hb.2 x hx

/-- Gate represents prior authenticated admission/conflict checks. -/
def select (o : Offer) (now : Int) (ready : Checkpoint → Bool)
    (gate : Bool) (xs : List Checkpoint) : Option Checkpoint :=
  if gate && decide (Active o now) then
    best (xs.filter (fun c => decide (Eligible o now ready c)))
  else none

theorem select_sound (o : Offer) (now : Int) (ready : Checkpoint → Bool)
    (gate : Bool) (xs : List Checkpoint) (c : Checkpoint)
    (h : select o now ready gate xs = some c) :
    c ∈ xs ∧ Eligible o now ready c := by
  unfold select at h
  split at h
  · have hm := (best_spec _ _ h).1
    simpa using hm
  · contradiction

theorem select_maximal (o : Offer) (now : Int) (ready : Checkpoint → Bool)
    (gate : Bool) (xs : List Checkpoint) (c : Checkpoint)
    (h : select o now ready gate xs = some c) :
    ∀ x ∈ xs, Eligible o now ready x → Before x c := by
  unfold select at h
  split at h
  · intro x hx he
    exact (best_spec _ _ h).2 x (by simp [hx, he])
  · contradiction

theorem select_complete (o : Offer) (now : Int) (ready : Checkpoint → Bool)
    (xs : List Checkpoint) (active : Active o now)
    (existsEligible : ∃ c ∈ xs, Eligible o now ready c) :
    ∃ c, select o now ready true xs = some c := by
  have ne : xs.filter (fun c => decide (Eligible o now ready c)) ≠ [] := by
    rcases existsEligible with ⟨c, hc, he⟩
    have mem : c ∈ xs.filter (fun c => decide (Eligible o now ready c)) := by simp [hc, he]
    intro empty
    simp [empty] at mem
  unfold select
  simp only [Bool.true_and, decide_eq_true_eq, active, ↓reduceIte]
  cases h : best (xs.filter (fun c => decide (Eligible o now ready c))) with
  | none => exact False.elim (ne ((best_none _).mp h))
  | some c => exact ⟨c, rfl⟩

theorem no_witness_no_selection (o : Offer) (now : Int) (gate : Bool)
    (xs : List Checkpoint) : select o now (fun _ => false) gate xs = none := by
  cases h : select o now (fun _ => false) gate xs with
  | none => rfl
  | some c =>
    have he := select_sound o now (fun _ => false) gate xs c h
    simp [Eligible] at he

/-- Executable receipt guard. proofCheck represents the cryptographic adapter;
readiness is deliberately not accepted as proof validity. -/
def accept (o : Offer) (now epsilon rho : Int) (c : Checkpoint)
    (authenticate proofCheck : Bool) : Bool :=
  if !authenticate then false
  else if !(decide (Active o now)) then false
  else if !(decide (c.issuer = o.issuer ∧ identity c ∈ o.accepted)) then false
  else if !(decide (0 ≤ epsilon ∧ 0 ≤ rho ∧ c.issued ≤ now - epsilon - rho ∧
      now + epsilon + rho ≤ c.expires ∧ now - c.issued + epsilon + rho ≤ o.age)) then false
  else proofCheck

theorem acceptance_checks (o : Offer) (now epsilon rho : Int) (c : Checkpoint)
    (authenticate proofCheck : Bool) (h : accept o now epsilon rho c authenticate proofCheck = true) :
    authenticate = true ∧ Active o now ∧ c.issuer = o.issuer ∧ identity c ∈ o.accepted ∧
    now - c.issued + epsilon + rho ≤ o.age ∧ proofCheck = true := by
  simp only [accept] at h
  repeat first | (split at h <;> simp_all)

theorem accepted_physical_age (o : Offer) (now epsilon rho actualNow actualIssued : Int)
    (c : Checkpoint) (authenticate proofCheck : Bool)
    (h : accept o now epsilon rho c authenticate proofCheck = true)
    (clock : actualNow ≤ now + epsilon) (issuerClock : c.issued - rho ≤ actualIssued) :
    actualNow - actualIssued ≤ o.age := by
  have checked := (acceptance_checks o now epsilon rho c authenticate proofCheck h).2.2.2.2.1
  omega

/-- Conditional semantic bridge, not a proof of cryptographic soundness. -/
theorem acceptance_evidence (o : Offer) (now epsilon rho : Int) (c : Checkpoint)
    (authenticate proofCheck : Bool) (ValidEvidence : Prop)
    (adapterSound : proofCheck = true → ValidEvidence)
    (h : accept o now epsilon rho c authenticate proofCheck = true) : ValidEvidence := by
  exact adapterSound (acceptance_checks o now epsilon rho c authenticate proofCheck h).2.2.2.2.2

#print axioms select_sound
#print axioms select_complete
#print axioms select_maximal
#print axioms no_witness_no_selection
#print axioms acceptance_checks
#print axioms accepted_physical_age
#print axioms acceptance_evidence
end TwilightExact
