-- From the repository root, run
-- lean +leanprover/lean4:v4.36.0 os/formal/Endpoint.lean
namespace AlakirOS

-- Project the two endpoint constructors in alakir-kernel/src/proc/ipc.rs.
-- Assume root authorization, a live target and an empty destination slot.
-- Both constructors include SEND. Only newEndpoint includes RECV.
-- Nat abstracts unsigned values. No arithmetic wraps in these transitions.
structure Endpoint where
  owner : Nat
  generation : Nat
  badge : Nat
  recv : Bool
  deriving Repr, DecidableEq

def notifyBadge : Nat := 2 ^ 62

def newEndpoint (pid gen : Nat) : Endpoint :=
  ⟨pid, gen, 0, true⟩

-- Model only the resulting destination cap. None means invalid badge.
def grant (src : Endpoint) (requested : Nat) : Option Endpoint :=
  if src.recv then
    if requested < notifyBadge then
      some { src with badge := requested, recv := false }
    else none
  else some src

-- Predict these results before running Lean.
#eval grant (newEndpoint 3 7) notifyBadge
#eval grant ⟨3, 7, 42, false⟩ notifyBadge

-- A tempting specification fails. A successful grant need not mean
-- that the requested badge was in range.
example : ∃ src dst b, grant src b = some dst ∧ b ≥ notifyBadge := by
  exact ⟨⟨3, 7, 42, false⟩, ⟨3, 7, 42, false⟩, notifyBadge, rfl, Nat.le_refl _⟩

-- One transition. Why does this proof need the hypothesis 'safe'?
theorem grant_preserves (src dst : Endpoint) (b : Nat)
    (safe : src.badge < notifyBadge) (ok : grant src b = some dst) :
    dst.badge < notifyBadge := by
  unfold grant at ok
  split at ok
  · split at ok
    · rename_i valid
      cases ok
      exact valid
    · contradiction
  · cases ok
    exact safe

-- All finite derivations, including re-grants. This overapproximates
-- which grants can happen by omitting the surrounding process checks.
inductive Derived : Endpoint → Prop where
  | create (pid gen : Nat) : Derived (newEndpoint pid gen)
  | give {src dst : Endpoint} (b : Nat) :
      Derived src → grant src b = some dst → Derived dst

theorem badge_range {ep : Endpoint} (h : Derived ep) :
    ep.badge < notifyBadge := by
  induction h with
  | create => change 0 < notifyBadge; decide
  | give b _ ok ih => exact grant_preserves _ _ b ih ok

#print axioms badge_range

-- Your turn. Uncomment and replace the placeholder with your proof.
-- Can you prove this without assuming that src is Derived?
-- theorem grant_send_only (src dst : Endpoint) (b : Nat)
--     (ok : grant src b = some dst) : dst.recv = false := by
--   unfold grant at ok
--   split at ok
--   · sorry
--   · sorry

end AlakirOS
