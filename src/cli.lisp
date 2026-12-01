;;;; src/cli.lisp — the `cl-payments' command: run a cl-payments node.
;;;;
;;;; All configuration comes from the environment, as cl-consensus's serve-node does, so
;;;; the same command serves the devnet's several node directories.  See USAGE.
;;;;
;;;; MAIN takes the argument list and RETURNS an exit code; it never quits.  bin/cl-payments
;;;; quits with what it returns, and the tests call it in the image -- which is also how a
;;;; Lisp machine with no shell runs it: (cl-payments.cli:main '("--help")).

(defpackage #:cl-payments.cli
  (:use #:cl)
  (:local-nicknames (#:w #:cl-payments.wire) (#:n #:cl-payments.node)
                    (#:chn #:cl-payments.chain))
  (:export #:main #:usage))

(in-package #:cl-payments.cli)

(defun usage (stream)
  (format stream "usage: cl-payments

Run a cl-payments Lightning node: listen for peers, keep its channels in CLP_DIR,
and serve until stopped.  CLP_DIR must hold node.key, a 32-byte hex secret.
Unaudited research software: never point it at mainnet.

options:
  -h, --help          this text

environment:
  CLP_DIR             node directory, holding node.key and channels.sexp (required)
  CLP_PORT            port to listen on (default 9935)
  CLP_NETWORK         mainnet | testnet | signet | regtest (default signet)
  CLP_BITCOIN_CLI     \"bitcoin-cli -signet -datadir=...\": the chain view (optional)
  CLP_BITCOIN_RPC     host:port of bitcoind's JSON-RPC: the chain view without a
                      subprocess (what modus uses)
  CLP_BITCOIN_COOKIE  with CLP_BITCOIN_RPC, the path of bitcoind's .cookie
  CLP_CONTROL_PORT    localhost control socket, one s-expression per line (optional)
  CLP_FUNDING_DEPTH   confirmations before a funding counts (default 3)
  CLP_TOWERS          comma-separated host:port control sockets of watchtowers
  CLP_CONNECT         <node_id>@host:port to dial on startup (optional)
  LISP                the Lisp bin/cl-payments runs on (default: sbcl)
"))

(defun env (name &optional default)
  (let ((v (uiop:getenv name))) (if (and v (plusp (length v))) v default)))

(defun main (args)
  (cond ((intersection args '("-h" "--help") :test #'string=)
         (usage *standard-output*) 0)
        (args
         (format *error-output* "cl-payments: takes no arguments (configure it with CLP_* variables), got ~{~s~^ ~}~%~%" args)
         (usage *error-output*) 2)
        ((not (env "CLP_DIR"))
         (format *error-output* "cl-payments: set CLP_DIR to the node directory~%~%")
         (usage *error-output*) 2)
        (t (handler-case (progn (serve) 0)
             (error (e) (format *error-output* "~&cl-payments: ~a~%" e) 1)))))

(defun serve ()
  (w:select-network (intern (string-upcase (env "CLP_NETWORK" "signet")) :keyword))
  (let* ((dir (env "CLP_DIR"))
         (port (parse-integer (env "CLP_PORT" "9935")))
         (node (n:make-node :dir dir :port port)))
    ;; Write our OWN pid, rather than letting the launching shell record what it
    ;; thinks it started.  `setsid nohup $LISP & echo $!` records setsid's pid, and
    ;; setsid forks — so the recorded pid belongs to a process that has already
    ;; exited, `kill` hits nothing, and the next start dies on address-in-use with
    ;; the previous daemon still holding the port.
    (with-open-file (s (merge-pathnames "clp.pid" (uiop:ensure-directory-pathname dir))
                       :direction :output :if-exists :supersede)
      (format s "~d~%" (sb-posix:getpid)))
    ;; A chain view, if we were told where bitcoind is.  Without one the daemon
    ;; still runs — it just cannot confirm fundings, see closes, or punish.
    (let ((cli (env "CLP_BITCOIN_CLI")) (rpc (env "CLP_BITCOIN_RPC")))
      (cond
        (rpc
         (let ((colon (position #\: rpc :from-end t)))
           (setf (n:node-chain node)
                 (chn:make-bitcoind-rpc (subseq rpc 0 colon) (parse-integer (subseq rpc (1+ colon)))
                                        :cookie-file (env "CLP_BITCOIN_COOKIE")))
           (format t "~&chain view: JSON-RPC ~a~%" rpc)))
        (cli
         (setf (n:node-chain node) (chn:make-bitcoind cli))
         (format t "~&chain view: ~a~%" cli))))
    (let ((d (env "CLP_FUNDING_DEPTH"))) (when d (setf (n:node-funding-depth node) (parse-integer d))))
    (let ((towers (env "CLP_TOWERS")))
      (when towers
        (setf (n:node-towers node) (uiop:split-string towers :separator ","))
        (format t "~&towers: ~a~%" towers)))
    (n:start node)
    ;; The control socket: one s-expression per line on localhost.
    (let ((cp (env "CLP_CONTROL_PORT")))
      (when cp (n:start-control-server node (parse-integer cp))))
    ;; This thread IS the node (see src/node.lisp's header): dial, then pump the net
    ;; layer -- which runs every peer's and the control socket's handlers -- and run the
    ;; file commands (see RUN-COMMANDS-ONCE) and the chain watcher, until the node stops.
    (let ((uri (env "CLP_CONNECT")))
      (when uri
        (handler-case (n:connect-to node uri :keep-alive nil)
          (error (e) (format t "~&outbound to ~a failed: ~a~%" uri e)))))
    (n:serve-forever node)))
