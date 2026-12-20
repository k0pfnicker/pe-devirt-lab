; nested_vm_pure_mix_equiv
; Beweist: 2-Layer Nested VM (toy_nested_vm_demo.dll) == 1L Stack VM == 1L Reg VM
(set-logic QF_BV)
(set-info :source "re_lab/nested_vm_x64_devirt.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))

(define-fun nested_2l () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))
(define-fun stack_1l () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))
(define-fun reg_1l () (_ BitVec 32)
  (bvadd #x9e3779b9 ((_ rotate_left 7) (bvxor #xa3c59ac3 ((_ extract 31 0) arg0)))))

(assert (or (not (= nested_2l stack_1l)) (not (= nested_2l reg_1l))))
(check-sat)
