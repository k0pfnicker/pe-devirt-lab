; Sammlung aller MBA- und Opaque-Predicate-Identitaeten (BV32)
; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)
(set-logic QF_BV)
(set-info :source "re_lab/equiv_checker_smt2.py")
(set-info :status unsat)

(declare-const a (_ BitVec 32))
(declare-const b (_ BitVec 32))
(declare-const x (_ BitVec 32))

(define-fun mba_xor_sub_lhs () (_ BitVec 32)
  (bvsub (bvadd a b) (bvmul #x00000002 (bvand a b))))

(define-fun mba_xor_sub_rhs () (_ BitVec 32)
  (bvxor a b))

(define-fun mba_add_split_lhs () (_ BitVec 32)
  (bvadd (bvand a b) (bvor a b)))

(define-fun mba_add_split_rhs () (_ BitVec 32)
  (bvadd a b))

(define-fun mba_xor_or_sub_and_lhs () (_ BitVec 32)
  (bvsub (bvor a b) (bvand a b)))

(define-fun mba_xor_or_sub_and_rhs () (_ BitVec 32)
  (bvxor a b))

(define-fun mba_or_and_not_add_lhs () (_ BitVec 32)
  (bvadd (bvand a (bvnot b)) b))

(define-fun mba_or_and_not_add_rhs () (_ BitVec 32)
  (bvor a b))

(define-fun mba_or_xor_and_not_lhs () (_ BitVec 32)
  (bvxor a (bvand (bvnot a) b)))

(define-fun mba_or_xor_and_not_rhs () (_ BitVec 32)
  (bvor a b))

(define-fun mba_sub_twos_comp_lhs () (_ BitVec 32)
  (bvadd a (bvadd (bvnot b) #x00000001)))

(define-fun mba_sub_twos_comp_rhs () (_ BitVec 32)
  (bvsub a b))

(define-fun mba_or_de_morgan_lhs () (_ BitVec 32)
  (bvnot (bvand (bvnot a) (bvnot b))))

(define-fun mba_or_de_morgan_rhs () (_ BitVec 32)
  (bvor a b))

(define-fun opq_even_consec_prod_lhs () (_ BitVec 32)
  (bvand (bvmul x (bvadd x #x00000001)) #x00000001))

(define-fun opq_even_consec_prod_rhs () (_ BitVec 32)
  #x00000000)

(define-fun opq_taut_or_not_lhs () (_ BitVec 32)
  (bvor x (bvnot x)))

(define-fun opq_taut_or_not_rhs () (_ BitVec 32)
  #xffffffff)

(define-fun opq_sq_mod4_ne2_lhs () Bool
  (not (= (bvand (bvmul x x) #x00000003) #x00000002)))

(define-fun opq_sq_mod4_ne2_rhs () Bool
  true)

(assert (or (not (= mba_xor_sub_lhs mba_xor_sub_rhs)) (not (= mba_add_split_lhs mba_add_split_rhs)) (not (= mba_xor_or_sub_and_lhs mba_xor_or_sub_and_rhs)) (not (= mba_or_and_not_add_lhs mba_or_and_not_add_rhs)) (not (= mba_or_xor_and_not_lhs mba_or_xor_and_not_rhs)) (not (= mba_sub_twos_comp_lhs mba_sub_twos_comp_rhs)) (not (= mba_or_de_morgan_lhs mba_or_de_morgan_rhs)) (not (= opq_even_consec_prod_lhs opq_even_consec_prod_rhs)) (not (= opq_taut_or_not_lhs opq_taut_or_not_rhs)) (not (= opq_sq_mod4_ne2_lhs opq_sq_mod4_ne2_rhs))))
(check-sat)
