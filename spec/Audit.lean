import Spec

/-! CI で、定理が使っている公理を表示する。`sorryAx` が出たら CI を落とす。 -/

#print axioms Spec.validVerifier_iff
#print axioms Spec.validVerifier_ascii
#print axioms Spec.redirect_exact_unless_loopback
#print axioms Spec.redirect_loopback_port_only
#print axioms Spec.redirect_allows_registered
#print axioms Spec.redirect_allows_loopback_port
#print axioms Spec.resolveCallback_sound
#print axioms Spec.resolveCallback_rejects_other_issuer
#print axioms Spec.resolveCallback_rejects_missing_iss
