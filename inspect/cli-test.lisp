;;;; inspect/cli-test.lisp — the cl-payments command's argument handling, in the image.
;;;;
;;;; Calls CL-PAYMENTS.CLI:MAIN the way bin/cl-payments does, minus the process: no node
;;;; starts, because every case here returns before listening.

(defpackage #:cl-payments.cli-test (:use #:cl) (:export #:run))
(in-package #:cl-payments.cli-test)

(defun call (&rest args)
  "MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (cl-payments.cli:main args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== cl-payments command ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call flag)
          (check (format nil "~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-payments" out)))))
      (multiple-value-bind (code out err) (call "--port=9735")
        (check "an argument: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-payments" err)))))
    (when (plusp fails) (error "cl-payments command: ~d failures" fails))
    t))
