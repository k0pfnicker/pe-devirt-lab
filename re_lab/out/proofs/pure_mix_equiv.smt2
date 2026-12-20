; Aequivalenzbeweis: vm_pure_mix(trunc32(arg0)) == toy_vm_x64_pure_mix(arg0)
; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)
(set-logic QF_BV)
(set-info :source "re_lab/equiv_checker_smt2.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))

(define-fun spec () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))

(define-fun impl () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))

(assert (not (= spec impl)))
(check-sat)
