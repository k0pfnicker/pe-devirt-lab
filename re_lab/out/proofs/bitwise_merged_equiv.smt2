; 3-Wege-Miter: bitwise_func == obf_cff_bitwise_merged == toy_vm_x64_bitwise_merged
; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)
(set-logic QF_BV)
(set-info :source "re_lab/equiv_checker_smt2.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))
(declare-const arg1 (_ BitVec 64))
(declare-const arg2 (_ BitVec 64))

(define-fun spec_vm () (_ BitVec 32)
  (let ((t0 ((_ extract 31 0) arg2))) (let ((t1 ((_ extract 31 0) arg0))) (let ((t2 ((_ extract 31 0) arg1))) (ite (= #x00000000 t0) (bvand t1 t2) (ite (= #x00000001 t0) (bvor t1 t2) (bvxor t1 t2)))))))

(define-fun impl_cff () (_ BitVec 32)
  (let ((t0 ((_ extract 31 0) arg2))) (let ((t1 ((_ extract 31 0) arg0))) (let ((t2 ((_ extract 31 0) arg1))) (ite (= #x00000000 t0) (bvand t1 t2) (ite (= #x00000001 t0) (bvor t1 t2) (bvxor t1 t2)))))))

(define-fun impl_bb () (_ BitVec 32)
  (let ((t0 ((_ extract 31 0) arg2))) (let ((t1 ((_ extract 31 0) arg0))) (let ((t2 ((_ extract 31 0) arg1))) (ite (= #x00000000 t0) (bvand t1 t2) (ite (= #x00000001 t0) (bvor t1 t2) (bvxor t1 t2)))))))

(assert (or (not (= spec_vm impl_cff)) (not (= spec_vm impl_bb))))
(check-sat)
