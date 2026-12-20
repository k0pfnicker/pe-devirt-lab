; Spezialisierungsbeweis: obf_cff_bitwise_merged(arg0, arg1, 0) == obf_cff_bitwise_f0(arg0, arg1)
; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)
(set-logic QF_BV)
(set-info :source "re_lab/equiv_checker_smt2.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))
(declare-const arg1 (_ BitVec 64))

(define-fun spec_f0 () (_ BitVec 32)
  (bvand ((_ extract 31 0) arg0) ((_ extract 31 0) arg1)))

(define-fun impl_f0 () (_ BitVec 32)
  (bvand ((_ extract 31 0) arg0) ((_ extract 31 0) arg1)))

(assert (not (= spec_f0 impl_f0)))
(check-sat)
