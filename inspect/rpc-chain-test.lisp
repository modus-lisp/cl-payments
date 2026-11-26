;;;; inspect/rpc-chain-test.lisp — MAKE-BITCOIND-RPC, the chain view over bitcoind's
;;;; JSON-RPC, against a stand-in bitcoind (cl-transport/http-server on 127.0.0.1, an
;;;; ephemeral port) that answers the way bitcoind does: the result unparsed in the reply,
;;;; Basic authorization from user/password or the .cookie file, errors in "error".
;;;;
;;;;   sbcl --non-interactive --load inspect/rpc-chain-test.lisp --eval '(rpc-chain-test:run)'
;;;;
;;;; What it pins: the method and params reach bitcoind as bitcoin-cli would send them
;;;; (a short integer as a number, a txid as a string); a decimal comes back as its exact
;;;; text, so %BTC->SAT sees 0.00012345 and not a float; an RPC error is a CHAIN-ERROR
;;;; carrying bitcoind's own message; a refused authorization is a CHAIN-ERROR too.

(require :asdf)
(asdf:initialize-source-registry
 (let ((here (make-pathname :name nil :type nil :defaults *load-truename*)))
   `(:source-registry (:tree ,(merge-pathnames "../" here))
                      (:tree ,(merge-pathnames "../../" here))
                      :inherit-configuration)))
(handler-bind ((warning #'muffle-warning))
  (asdf:load-system "cl-payments")
  (asdf:load-system "cl-transport/http-server"))

(defpackage #:rpc-chain-test
  (:use #:cl)
  (:local-nicknames (#:chn #:cl-payments.chain) (#:http #:cl-transport.http-server))
  (:export #:run))
(in-package #:rpc-chain-test)

(defvar *checks* 0)
(defvar *fails* 0)
(defun ok (label result &optional detail)
  (incf *checks*)
  (if result
      (format t "~&  ok    ~a~%" label)
      (progn (incf *fails*) (format t "~&  FAIL  ~a~@[ — ~a~]~%" label detail)))
  result)

(defun reply (id result &optional error)
  (format nil "{\"result\":~a,\"error\":~a,\"id\":~s}" result (or error "null") id))

(defun fake-bitcoind (request)
  "The stand-in.  Runs on an http-server connection thread and stores nothing."
  (let ((auth (http:request-header request "authorization"))
        (body (http:request-body-string request)))
    (cond
      ((not (member auth '("Basic dXNlcjpwYXNz" "Basic X19jb29raWVfXzphYmM=") :test #'equal))
       (http:respond request "" :status 401))
      (t
       (http:respond
        request
        (cond
          ((search "\"getblockcount\"" body) (reply "clp" "123"))
          ((search "\"getblockhash\",\"params\":[5]" body) (reply "clp" "\"00ff\""))
          ((search "\"estimatesmartfee\",\"params\":[6]" body)
           (reply "clp" "{\"feerate\":0.00012345,\"blocks\":6}"))
          ((search "\"gettxout\",\"params\":[\"abcd\",1]" body) (reply "clp" "null"))
          ((search "\"sendrawtransaction\"" body)
           (reply "clp" "null" "{\"code\":-26,\"message\":\"non-BIP68-final\"}"))
          (t (reply "clp" "null" (format nil "{\"code\":-32601,\"message\":~s}" body))))
        :content-type "application/json")))))

(defun run ()
  (setf *checks* 0 *fails* 0)
  (format t "~&=== the chain view over JSON-RPC ===~%")
  (let* ((server (http:start-server :host "127.0.0.1" :port 0 :log nil :handler #'fake-bitcoind))
         (port (http:server-port server))
         (cookie (format nil "/tmp/clp-rpc-chain-test-~d.cookie" (random 1000000 (make-random-state t)))))
    (unwind-protect
         (let ((chain (chn:make-bitcoind-rpc "127.0.0.1" port :user "user" :password "pass")))
           (ok "getblockcount, user and password: CHAIN-HEIGHT is 123"
               (eql 123 (ignore-errors (chn:chain-height chain))))
           (ok "a short integer goes as a number, the result string unquoted"
               (equal "00ff" (ignore-errors (chn::%cli chain "getblockhash" "5"))))
           (let ((text (ignore-errors (chn::%cli chain "estimatesmartfee" "6"))))
             (ok "a decimal comes back as its exact text" (equal text "{\"feerate\":0.00012345,\"blocks\":6}") text)
             (ok "and reads as exact satoshis" (eql 12345 (and text (chn::%json-decimal text "feerate")))))
           (ok "a txid goes as a string; a null result is empty, as bitcoin-cli prints it"
               (equal "" (ignore-errors (chn::%cli chain "gettxout" "abcd" "1"))))
           (let ((e (handler-case (progn (chn::%cli chain "sendrawtransaction" "00") nil)
                      (chn:chain-error (e) e))))
             (ok "an RPC error is a CHAIN-ERROR with bitcoind's message"
                 (and e (search "non-BIP68-final" (princ-to-string e))) (and e (princ-to-string e))))
           (with-open-file (s cookie :direction :output :if-exists :supersede)
             (write-line "__cookie__:abc" s))
           (ok "the .cookie file authorizes"
               (eql 123 (ignore-errors (chn:chain-height (chn:make-bitcoind-rpc "127.0.0.1" port :cookie-file cookie)))))
           (ok "a wrong password is a CHAIN-ERROR"
               (handler-case (progn (chn:chain-height (chn:make-bitcoind-rpc "127.0.0.1" port :user "user" :password "nope")) nil)
                 (chn:chain-error () t))))
      (ignore-errors (delete-file cookie))
      (http:stop-server server)))
  (format t "~&~%~d checks, ~d failures~%" *checks* *fails*)
  (zerop *fails*))
