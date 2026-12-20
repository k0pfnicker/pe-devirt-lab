; 3-Wege-Miter (Pfadbedingung arg0 >= arg1): fn04_mix_disk_params == win_fn04_from_trace == obf_cff_mix
; Erzeugt von re_lab/equiv_checker_smt2.py (erwartetes Ergebnis: unsat)
(set-logic QF_BV)
(set-info :source "re_lab/equiv_checker_smt2.py")
(set-info :status unsat)

(declare-const arg0 (_ BitVec 64))
(declare-const arg1 (_ BitVec 64))
(declare-const arg2 (_ BitVec 64))

(define-fun spec_fn04 () (_ BitVec 32)
  (let ((t0 (bvxor ((_ extract 31 0) (bvlshr arg2 #x0000000000000020)) ((_ extract 31 0) (bvlshr (bvsub arg0 arg1) #x0000000000000010))))) (let ((t1 (bvxor ((_ extract 31 0) arg2) ((_ extract 31 0) (bvlshr arg0 #x0000000000000014))))) (let ((t2 (bvadd (bvmul #x0000000085ebca77 ((_ zero_extend 32) t0)) (bvmul #x000000009e3779b1 ((_ zero_extend 32) t1))))) (let ((t3 (bvxor (bvxor ((_ extract 31 0) (bvsub t2 (bvmul #x00000000fffffffb (bvlshr ((_ extract 63 0) (bvlshr (bvmul #x0000000000000000800000028000000d ((_ zero_extend 64) t2)) #x00000000000000000000000000000040)) #x000000000000001f)))) (bvlshr t0 #x00000007)) (bvshl t1 #x0000000d)))) (let ((t4 (bvor (bvand #x00ff00ff (bvlshr t3 #x00000008)) (bvand #xff00ff00 (bvshl t3 #x00000008))))) (bvxor (bvlshr t4 #x00000010) (bvmul #x045d9f3b t4))))))))

(define-fun impl_win () (_ BitVec 32)
  (let ((t0 (bvxor ((_ extract 31 0) (bvlshr arg2 #x0000000000000020)) ((_ extract 31 0) (bvlshr (bvsub arg0 arg1) #x0000000000000010))))) (let ((t1 (bvxor ((_ extract 31 0) arg2) ((_ extract 31 0) (bvlshr arg0 #x0000000000000014))))) (let ((t2 (bvadd (bvmul #x0000000085ebca77 ((_ zero_extend 32) t0)) (bvmul #x000000009e3779b1 ((_ zero_extend 32) t1))))) (let ((t3 (bvxor (bvxor ((_ extract 31 0) (bvsub t2 (bvmul #x00000000fffffffb (bvlshr ((_ extract 63 0) (bvlshr (bvmul #x0000000000000000800000028000000d ((_ zero_extend 64) t2)) #x00000000000000000000000000000040)) #x000000000000001f)))) (bvlshr t0 #x00000007)) (bvshl t1 #x0000000d)))) (let ((t4 (bvor (bvand #x00ff00ff (bvlshr t3 #x00000008)) (bvand #xff00ff00 (bvshl t3 #x00000008))))) (bvxor (bvlshr t4 #x00000010) (bvmul #x045d9f3b t4))))))))

(define-fun impl_cff () (_ BitVec 32)
  (let ((t0 (bvxor ((_ extract 31 0) (bvlshr arg2 #x0000000000000020)) ((_ extract 31 0) (bvlshr (bvsub arg0 arg1) #x0000000000000010))))) (let ((t1 (bvxor ((_ extract 31 0) arg2) ((_ extract 31 0) (bvlshr arg0 #x0000000000000014))))) (let ((t2 (bvadd (bvmul #x0000000085ebca77 ((_ zero_extend 32) t0)) (bvmul #x000000009e3779b1 ((_ zero_extend 32) t1))))) (let ((t3 (bvxor (bvxor ((_ extract 31 0) (bvsub t2 (bvmul #x00000000fffffffb (bvlshr ((_ extract 63 0) (bvlshr (bvmul #x0000000000000000800000028000000d ((_ zero_extend 64) t2)) #x00000000000000000000000000000040)) #x000000000000001f)))) (bvlshr t0 #x00000007)) (bvshl t1 #x0000000d)))) (let ((t4 (bvor (bvand #x00ff00ff (bvlshr t3 #x00000008)) (bvand #xff00ff00 (bvshl t3 #x00000008))))) (bvxor (bvlshr t4 #x00000010) (bvmul #x045d9f3b t4))))))))

(assert (bvuge arg0 arg1))
(assert (or (not (= spec_fn04 impl_win)) (not (= spec_fn04 impl_cff))))
(check-sat)
