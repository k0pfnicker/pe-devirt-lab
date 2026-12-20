; nested_vm_bitwise_merged_equiv
; Beweist: 2-Layer Nested VM (toy_nested_vm_demo.dll) == 1L Stack VM == 1L Reg VM
(set-logic QF_BV)
(set-info :source "re_lab/nested_vm_x64_devirt.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))
(declare-const arg1 (_ BitVec 64))
(declare-const arg2 (_ BitVec 64))

(define-fun nested_2l () (_ BitVec 32)
  (let ((t0 ((_ extract 31 0) arg2))) (let ((t1 ((_ extract 31 0) arg0))) (let ((t2 ((_ extract 31 0) arg1))) (ite (= #x00000000 t0) (bvand t1 t2) (ite (= #x00000001 t0) (bvor t1 t2) (bvxor t1 t2)))))))
(define-fun stack_1l () (_ BitVec 32)
  (let ((t0 ((_ extract 31 0) arg2))) (let ((t1 ((_ extract 31 0) arg0))) (let ((t2 ((_ extract 31 0) arg1))) (ite (= #x00000000 t0) (bvand t1 t2) (ite (= #x00000001 t0) (bvor t1 t2) (bvxor t1 t2)))))))
(define-fun reg_1l () (_ BitVec 32)
  (let ((t0 ((_ extract 31 0) arg2))) (let ((t1 ((_ extract 31 0) arg0))) (let ((t2 ((_ extract 31 0) arg1))) (ite (= #x00000000 t0) (bvand t1 t2) (ite (= #x00000001 t0) (bvor t1 t2) (bvxor t1 t2)))))))

(assert (or (not (= nested_2l stack_1l)) (not (= nested_2l reg_1l))))
(check-sat)
