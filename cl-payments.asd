;;;; cl-payments.asd

(defsystem "cl-payments"
  :description "A from-scratch, clean-room Lightning Network implementation in
                Common Lisp — the BOLT stack on top of cl-consensus's Bitcoin
                consensus engine.  Nothing wraps LND or Core Lightning."
  :version "0.0.1"
  :author "ynniv"
  :license "MIT"
  ;; cl-consensus arrives here, at BOLT #3.  Everything before this point was
  ;; Lightning's own wire format and could stand alone; a commitment transaction
  ;; is a BITCOIN transaction, and the premise of this project is that we
  ;; validate it with our own consensus engine rather than trusting that what we
  ;; built is spendable.  It brings a UTXO store and an HTTP server along with
  ;; it, which is more than this needs, but a second serializer would be a second
  ;; thing to be subtly wrong.
  ;; FIXED + NATRIUM: every private key and secret scalar we own lives in fixed
  ;; memory (never a Lisp integer, never an ordinary heap vector) and is hashed
  ;; with natrium's streaming SHA-256 / HMAC / HKDF into fixed outputs.
  :depends-on ("natrium" "secp256k1-fast" "bordeaux-threads"
               "cl-transport" "cl-transport/sockets" "cl-consensus"
               "trivial-gray-streams")                   ; net-stream.lisp's stream
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "net-stream")  ; TCP on cl-consensus's net layer: one owner thread, one net thread
     (:file "crypto")      ; BOLT #8 primitives: HKDF, ChaCha20-Poly1305, ECDH
     (:file "wire")        ; BOLT #1: readers/writers, BigSize, TLV, message envelope
     (:file "transport")   ; BOLT #8: Noise_XK handshake + encrypted transport
     (:file "features")    ; BOLT #9: feature bits and their negotiation rules
     (:file "peer")        ; BOLT #1: init/ping/pong/error + the async read loop
     (:file "gossip")      ; BOLT #7: gossip messages, signatures, routing graph
     (:file "keys")        ; BOLT #3: per-commitment key derivation + revocation
     (:file "commitment")  ; BOLT #3: commitment transactions and their scripts
     (:file "channel")     ; BOLT #2: opening a channel
     (:file "updates")     ; BOLT #2: the HTLC lifecycle and its state machine
     (:file "forward")    ; BOLT #4: the forwarding decision
     (:file "live")       ; BOLT #2: the commitment cycle on a live channel
     (:file "onion")      ; BOLT #4: the Sphinx onion
     (:file "invoice")    ; BOLT #11: invoices
     (:file "route")      ; pathfinding over the gossip graph
     (:file "chain")      ; the chain view: bitcoind, or a mock
     (:file "onchain")    ; BOLT #5: answering a commitment on chain
     (:file "node")       ; the daemon: listener, peer registry, channel state
     (:file "cli"))))     ; the cl-payments command (bin/cl-payments): MAIN returns an exit code
  :in-order-to ((test-op (test-op "cl-payments/test"))))

(defsystem "cl-payments/test"
  :description "The offline gate suite: RFC 5869 / RFC 8439 crypto vectors, BOLT #1
                BigSize and TLV vectors, and the BOLT #8 handshake + key-rotation
                vectors — all from the specs, no network and no peer required."
  :depends-on ("cl-payments" "cl-transport/http-server")   ; rpc-chain-test's stand-in bitcoind
  :serial t
  :components ((:module "inspect"
                :serial t
                :components ((:file "harness")
                             (:file "crypto-test")
                             (:file "wire-test")
                             (:file "transport-test")
                             (:file "peer-test")
                             (:file "gossip-test")
                             (:file "gossip-encode-test")
                             (:file "keys-test")
                             (:file "commitment-test")
                             (:file "commitment-anchors-test")
                             (:file "channel-test")
                             (:file "updates-test")
                             (:file "forward-test")
                             (:file "live-test")
                             (:file "onion-test")
                             (:file "invoice-test")
                             (:file "route-test")
                             (:file "onchain-test")
                             (:file "rail-test")
                             (:file "run-all")
                             (:file "loopback-test")   ; the stack against itself over TCP
                             (:file "rpc-chain-test")  ; the chain view against a stand-in bitcoind
                             (:file "daemon-test")     ; two daemons and a tower, mock chain
                             (:file "cli-test"))))     ; bin/cl-payments's arguments, in the image
  ;; Each RUN signals an error on a failure: test-op ignores what PERFORM returns.
  ;; daemon-test runs last: it selects signet for the whole image.
  :perform (test-op (o c) (uiop:symbol-call '#:cl-payments.test '#:run-all)
                          (uiop:symbol-call '#:loopback-test '#:run)
                          (uiop:symbol-call '#:rpc-chain-test '#:run)
                          (uiop:symbol-call '#:daemon-test '#:run)
                          (uiop:symbol-call '#:cl-payments.cli-test '#:run)))
