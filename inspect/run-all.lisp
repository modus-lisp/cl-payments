;;;; inspect/run-all.lisp
;;;;
;;;; The offline gate suite — every check in one command, no network, no peer,
;;;; no Bitcoin node.  Mirrors cl-consensus's offline gates: if this is
;;;; green, the primitives and the wire format agree with the specs that define
;;;; them.  What it CANNOT tell you is whether a real implementation will talk to
;;;; us — that is inspect/live-peer.lisp, against the signet devnet.

(in-package #:cl-payments.test)

(defun run-all ()
  (setf *checks* 0 *failures* '())
  (format t "~&cl-payments — offline gates~%")
  (run-crypto-tests)
  (run-wire-tests)
  (run-transport-tests)
  (run-peer-tests)
  (run-gossip-tests)
  (run-gossip-encode-tests)
  (run-accept-tests)
  (run-forward-tests)
  (run-live-tests)
  (run-onion-tests)
  (run-invoice-tests)
  (run-route-tests)
  (run-onchain-tests)
  (run-rail-tests)
  (run-watcher-tests)
  (run-htlc-claim-tests)
  (run-keys-tests)
  (run-commitment-tests)
  (run-commitment-anchors-tests)
  (run-channel-tests)
  (run-updates-tests)
  ;; An error, not a quit or NIL: test-op ignores what PERFORM returns, and the suite
  ;; runs in the caller's image.
  (unless (report) (error "cl-payments vector gates: ~d failures" (length *failures*)))
  t)
