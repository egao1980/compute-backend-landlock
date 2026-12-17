(in-package #:compute-backend-landlock)

;;; Mechanisms, best first. A LANDLOCK-BACKEND uses exactly one: the one asked
;;; for, or with :AUTO the highest-ranked available one. Its features are that
;;; mechanism's on that host — never a union, never "read-all and hope".
;;;
;;; :BWRAP (rank 20) — bubblewrap: a mount namespace builds the file view
;;;   (ro-bind / or the read set, binds for the writable set, a mode-0000
;;;   read-only tmpfs or /dev/null over deny-read entries), --unshare-net for
;;;   :NONE, --unshare-pid --die-with-parent, --new-session. When the confinement
;;;   needs what bwrap cannot do (limits, a port allowlist, the Unix socket
;;;   filter of every NETWORK but :ALLOW) the trampoline is chained inside it
;;;   with :FILESYSTEM NIL (CHAIN-TRAMPOLINE-P).
;;;     available: Linux, bwrap on PATH and usable.
;;;     features: :FILESYSTEM :READ-SYSTEM :DENY-READ :NETWORK-ALLOW, :NETWORK-NONE
;;;       with seccomp, :NETWORK-PORTS when ABI ≥ 4 and seccomp, the four limits.
;;; :LANDLOCK (rank 10) — the trampoline alone: Landlock for the filesystem
;;;   (an allow-list: read rules, write rules), user + mount namespaces for
;;;   deny-read, a net namespace or seccomp for :NONE, Landlock TCP rules +
;;;   seccomp (UDP) for ports, setrlimit for limits.
;;;     available: Linux and ABI ≥ 3 (below 3 truncate(2) is not confined, #4).
;;;     features: :FILESYSTEM :READ-SYSTEM :NETWORK-ALLOW always; :DENY-READ with
;;;       user namespaces; :NETWORK-NONE with seccomp; :NETWORK-PORTS when ABI ≥ 4
;;;       and seccomp; the four limits.
;;; Every NETWORK but :ALLOW refuses socket(AF_UNIX) with seccomp: neither a net
;;; namespace nor Landlock stops connect(2) to a socket file (#3). Seatbelt
;;; does the same (Unix sockets only with network*).
;;; :NETWORK-HOSTS is never offered (a filtering proxy, not in R4d).
;;; Features are listed in +CONFINEMENT-FEATURES+ order.
;;;
;;; Given: the table and MECHANISM-RANK. Stubbed: the rest.

(defparameter +mechanisms+
  '((:bwrap 20 "bubblewrap (mount, user, pid, net namespaces)")
    (:landlock 10 "Landlock trampoline (Landlock, seccomp, namespaces when allowed)"))
  "(name rank description), best first.")

(defun mechanism-rank (mechanism)
  "MECHANISM's rank (higher is preferred). Unknown → LANDLOCK-ERROR."
  (let ((entry (assoc mechanism +mechanisms+)))
    (unless entry
      (error 'landlock-error :message (format nil "unknown mechanism ~s (want ~{~s~^, ~})"
                                              mechanism (mapcar #'first +mechanisms+))))
    (second entry)))

(defun mechanism-available-p (mechanism host)
  "→ (values available-p reason): whether MECHANISM can confine on HOST, and when not a
string saying why (\"not Linux\", \"bwrap not found\", \"bwrap not usable …\",
\"Landlock ABI 0 …\"). Unknown MECHANISM → LANDLOCK-ERROR."
  (mechanism-rank mechanism)            ; unknown → LANDLOCK-ERROR
  (cond ((not (host-linux-p host))
         (values nil "not Linux"))
        ((eq mechanism :bwrap)
         (cond ((null (host-bwrap host))
                (values nil "bwrap not found on PATH"))
               ((not (host-bwrap-usable-p host))
                (values nil (format nil "bwrap ~a is not usable (its user/pid/net namespace ~
                                         sandbox did not run)"
                                    (host-bwrap host))))
               (t (values t nil))))
        ((eq mechanism :landlock)
         (let ((abi (host-landlock-abi host)))
           (cond ((zerop abi)
                  (values nil "Landlock ABI 0 (the kernel has no Landlock, or it is not in the LSM list)"))
                 ((< abi 3)
                  ;; truncate(2) is a Landlock right from ABI 3 only: below it any file the
                  ;; user may write could be emptied outside WRITABLE (#4).
                  (values nil (format nil "Landlock ABI ~d < 3: truncate(2) outside WRITABLE ~
                                  is not confined (kernel 6.2 or later)" abi)))
                 (t (values t nil)))))))

(defun %ports-p (host)
  "Port allowlists: Landlock TCP rules (ABI ≥ 4) plus the seccomp filter for UDP/raw."
  (and (>= (host-landlock-abi host) 4) (%seccomp-p host)))

(defun mechanism-features (mechanism host)
  "The confinement features MECHANISM enforces on HOST (see the table above); NIL when
it is not available there."
  (unless (mechanism-available-p mechanism host)
    (return-from mechanism-features nil))
  (let ((have (append '(:filesystem :read-system :network-allow
                        :cpu-limit :memory-limit :file-size-limit :process-limit)
                      (ecase mechanism
                        (:bwrap '(:deny-read))
                        (:landlock (when (%userns-p host) '(:deny-read))))
                      ;; :NONE refuses Unix-domain sockets with the seccomp filter on both mechanisms
                      ;; (#3): neither a net namespace nor Landlock stops connect(2) to a socket file.
                      (when (%seccomp-p host) '(:network-none))
                      (when (%ports-p host) '(:network-ports)))))
    (remove-if-not (lambda (feature) (member feature have)) sc:+confinement-features+)))

(defun available-mechanisms (host)
  "The mechanisms available on HOST, best first."
  (loop for (mechanism) in (sort (copy-list +mechanisms+) #'> :key #'second)
        when (mechanism-available-p mechanism host) collect mechanism))

(defun select-mechanism (requested host)
  "REQUESTED :AUTO → the best available mechanism on HOST or NIL; a mechanism name → it
when available, else NIL."
  (if (eq requested :auto)
      (first (available-mechanisms host))
      (and (mechanism-available-p requested host) requested)))
