(in-package #:compute-backend-landlock/tests)

;;; The real kernel. Linux only; in the CI VM jobs (COMPUTE_LANDLOCK_CI_MODE)
;;; the mode's mechanism must be there — absent is a failure, not a skip.

(deftest probe-host-off-linux
  (if (linux-p)
      (skip "not Linux only")
      (let ((h (probe-host)))
        (ok (host-facts-p h))
        (ok (not (host-linux-p h)))
        (ok (= 0 (landlock-abi)))
        (ok (null (available-mechanisms h)))
        (multiple-value-bind (ok reason) (sc:confinement-available-p (make-landlock-backend))
          (ok (null ok))
          (ok (and (stringp reason) (search "Linux" reason)))))))

(deflinux landlock-abi-probe
  (let ((abi (landlock-abi)))
    (format t "~&;; Landlock ABI ~d; host ~a; CI mode ~(~a~)~%" abi (probe-host) (ci-mode))
    (ok (and (integerp abi) (<= 0 abi +landlock-max-abi+)))
    (when (ci-mode)
      (ok (>= abi 1) "the CI runner kernel has Landlock (fails loudly if an image drops it)"))))

(defun measured-root-symlinks ()
  "Which of /bin /sbin /lib /lib64 are symlinks here (in that order)."
  (loop for path in '("/bin" "/sbin" "/lib" "/lib64")
        for dir = (uiop:ensure-directory-pathname path)
        for true = (ignore-errors (truename dir))
        when (and true (string/= (uiop:native-namestring dir) (uiop:native-namestring true)))
          collect path))

(deflinux probe-host-on-linux
  (let ((h (probe-host)))
    (ok (host-linux-p h))
    (ok (= (landlock-abi) (host-landlock-abi h)))
    (ok (eq h (probe-host)) "cached")
    (ok (host-facts-p (probe-host :refresh t)))
    (ok (member (host-arch h) '(:x86-64 :arm64)))
    (ok (equal (measured-root-symlinks) (mapcar #'car (host-root-symlinks h)))
        "root-symlinks: exactly the symlinked /bin /sbin /lib /lib64, in that order")
    (loop for (path . target) in (host-root-symlinks h)
          do (ok (equal (truename (uiop:ensure-directory-pathname path))
                        (truename (uiop:merge-pathnames* (uiop:ensure-directory-pathname target) #p"/")))
                 (format nil "~a -> ~a" path target)))
    (case (ci-mode)
      (:bwrap
       (ok (host-bwrap-usable-p h) "apt bubblewrap + userns sysctl 0")
       (ok (host-user-namespaces-p h)))
      (:landlock
       (ok (null (host-bwrap h)) "no bwrap in this job")
       (ok (host-user-namespaces-p h) "userns sysctl 0"))
      (:restricted
       (ok (null (host-bwrap h)))
       (ok (not (host-user-namespaces-p h)) "AppArmor restrict_unprivileged_userns = 1")
       (ok (host-seccomp-p h))))))

(deflinux auto-picks-the-mode-mechanism
  (let ((expected (case (ci-mode) (:bwrap :bwrap) ((:landlock :restricted) :landlock))))
    (if expected
        (ok (eq expected (backend-mechanism (make-landlock-backend))))
        (skip "outside the CI VM jobs"))))

(defun call-in-area (fn)
  (with-tree (root)
    (funcall fn root (area-confinement root :read (if (host-user-namespaces-p (probe-host))
                                                       :all :system)))))

(defmacro with-mechanisms ((backend) &body body)
  "BODY once per available mechanism (:LANDLOCK required in every CI mode, :BWRAP in
the bwrap job)."
  `(dolist (m '(:bwrap :landlock))
     (let ((,backend (require-mechanism m (if (eq m :bwrap) '(:bwrap) '(:bwrap :landlock :restricted)))))
       (when ,backend
         (testing (format nil "~(~a~)" m)
           ,@body)))))

(deflinux run-confined-echo
  (with-mechanisms (b)
    (call-in-area
     (lambda (root c)
       (declare (ignore root))
       (let ((c (if (sc:confinement-supports-p b :deny-read)
                    c
                    (sc:make-confinement :writable (sc:confinement-writable c) :read :system))))
         (let ((r (sc:run-confined b c '("/bin/sh" "-c" "echo hi; echo $TMPDIR"))))
           (ok (eql 0 (sc:sandbox-result-exit-code r)) (sc:sandbox-result-stderr r))
           (ok (uiop:string-prefix-p "hi" (sc:sandbox-result-stdout r)))))))))

(deflinux trampoline-exec-failure
  (let ((b (require-mechanism :landlock '(:bwrap :landlock :restricted))))
    (when b
      (with-tree (root)
        (let ((r (sc:run-confined b (area-confinement root :read :system) '("/nonexistent/command"))))
          (ok (eql +trampoline-exec-exit+ (sc:sandbox-result-exit-code r)))
          (ok (search "landlock-exec" (sc:sandbox-result-stderr r))))))))

(defun run-trampoline (plan argv &key (script (trampoline-pathname)))
  "Run the trampoline (or SCRIPT) with PLAN directly (no confine-command)
→ (values stdout stderr exit-code)."
  (uiop:run-program (append (trampoline-argv plan :script script) argv)
                    :output :string :error-output :string :ignore-error-status t))

(defun threaded-trampoline (root idle-threads)
  "A script in ROOT that starts IDLE-THREADS threads and then is the trampoline: what a
process with another thread gets. It runs in a bare SBCL without any system."
  (let ((path (sub root "threaded.lisp")))
    (with-open-file (s path :direction :output :if-exists :supersede)
      (format s "(dotimes (i ~d) (sb-thread:make-thread (lambda () (loop (sleep 60)))))~%"
              idle-threads)
      (format s "(load ~s)~%" (namestring (trampoline-pathname))))
    path))

(deflinux trampoline-refuses-threads
  (let ((b (require-mechanism :landlock '(:landlock :bwrap :restricted))))
    (when b
      (with-tree (root)
        (let* ((plan (trampoline-plan (area-confinement root :read :system :deny-read nil)
                                      (landlock-backend-host b) nil))
               (plan (list* :unshare '(:user :net)
                            (loop for (k v) on plan by #'cddr
                                  unless (eq k :unshare) append (list k v)))))
          (flet ((run (idle-threads)
                   (multiple-value-bind (out err code)
                       (run-trampoline plan '("/bin/true")
                                       :script (threaded-trampoline root idle-threads))
                     (declare (ignore out))
                     (values code err))))
            (multiple-value-bind (code err) (run 1)
              (ok (eql +trampoline-setup-exit+ code) "multi-threaded unshare refused")
              (ok (search "landlock-exec: threads:" err) err))
            (multiple-value-bind (code err) (run 0)
              (when (host-user-namespaces-p (landlock-backend-host b))
                (ok (eql 0 code) "the same script without the thread runs the command"))
              (ok (not (search "landlock-exec: threads:" err)) err))))))))

(deflinux trampoline-single-threaded-unshare
  (let ((b (require-mechanism :landlock '(:landlock :bwrap :restricted))))
    (when b
      (with-tree (root)
        (let ((plan (trampoline-plan (area-confinement root :read :system :deny-read nil)
                                     (landlock-backend-host b) nil)))
          (multiple-value-bind (out err code) (run-trampoline plan '("/bin/echo" "ok"))
            (if (host-user-namespaces-p (landlock-backend-host b))
                (progn
                  (ok (equal '(:user :net) (getf plan :unshare)))
                  (ok (eql 0 code) err)
                  (ok (equal (format nil "ok~%") out)))
                (progn
                  (ok (null (getf plan :unshare)) "restricted: seccomp, no namespaces")
                  (ok (eql 0 code) err)))))))))

(deflinux trampoline-unshare-fails-closed
  (if (and (eq (ci-mode) :restricted) (require-mechanism :landlock '(:restricted)))
      (with-tree (root)
        (let ((plan (list :abi (landlock-abi) :rules nil :unshare '(:user :mount)
                          :masks (list (list :tmpfs (ns (sub root "secrets/"))))
                          :network :allow :scopes nil :rlimits nil :no-new-privs t)))
          (multiple-value-bind (out err code) (run-trampoline plan '("/bin/cat" "secrets/token"))
            (ok (eql +trampoline-setup-exit+ code) "a mask it cannot make → refused, not run")
            (ok (not (search "secret" out)))
            (ok (search "landlock-exec" err)))))
      (skip "the restricted CI job only (namespaces must fail there)")))

(deflinux file-size-limit
  (with-mechanisms (b)
    (with-tree (root)
      (let* ((c (area-confinement root :read :system :deny-read nil :file-size-limit 1024))
             (r (sc:run-confined b c '("/bin/sh" "-c" "echo ran; head -c 4096 /dev/zero > big"))))
        (ok (uiop:string-prefix-p "ran" (sc:sandbox-result-stdout r))
            (format nil "the command ran (not an exec failure): ~a" (sc:sandbox-result-stderr r)))
        (ok (not (eql 0 (sc:sandbox-result-exit-code r))))
        (ok (<= (or (ignore-errors (with-open-file (s (sub root "area/big")) (file-length s))) 0)
                1024))))))

(deflinux read-system-hides-outside
  (with-mechanisms (b)
    (with-tree (root)
      (let ((r (sc:run-confined b (area-confinement root :read :system :deny-read nil)
                                (list "/bin/sh" "-c" "echo ran; exec /bin/cat \"$1\"" "sh"
                                      (uiop:native-namestring (sub root "outside/victim"))))))
        (ok (uiop:string-prefix-p "ran" (sc:sandbox-result-stdout r))
            (format nil "the command ran (not an exec failure): ~a" (sc:sandbox-result-stderr r)))
        (ok (not (eql 0 (sc:sandbox-result-exit-code r))))
        (ok (not (search "original" (sc:sandbox-result-stdout r))))))))

(deflinux read-system-runs-the-command
  ;; READ :SYSTEM must still exec binaries: on merged-/usr hosts bwrap's new root needs
  ;; the /bin /lib /lib64 symlinks (HOST-ROOT-SYMLINKS) or the ELF interpreter is missing.
  (with-mechanisms (b)
    (with-tree (root)
      (let ((r (sc:run-confined b (area-confinement root :read :system :deny-read nil)
                                '("/bin/sh" "-c" "echo ran"))))
        (ok (eql 0 (sc:sandbox-result-exit-code r)) (sc:sandbox-result-stderr r))
        (ok (equal (format nil "ran~%") (sc:sandbox-result-stdout r)))))))

;;; 2026-12-17 review (compute-backend-landlock#3, #4, #5). Each runs under every
;;; mechanism the CI job has, READ :ALL (no deny entries, so no namespaces needed) and
;;; READ :SYSTEM.

(defun python3 ()
  (uiop:file-exists-p "/usr/bin/python3"))

#+(and sbcl unix)
(defun call-with-unix-listener (path fn)
  "FN with a stream Unix socket listening on PATH (nothing accepts: the kernel completes
a connect up to the backlog)."
  (let ((s (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
    (unwind-protect
         (progn (sb-bsd-sockets:socket-bind s path)
           (sb-bsd-sockets:socket-listen s 8)
           (funcall fn))
      (sb-bsd-sockets:socket-close s)
      (ignore-errors (delete-file path)))))

(defparameter +unix-connect-script+
  "import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
print('connected')")

(deflinux unix-socket-outside-refused
  ;; #3: a pathname Unix socket outside WRITABLE (a session bus, docker.sock) is not
  ;; connectable unless NETWORK :ALLOW, under both mechanisms.
  #-(and sbcl unix) (skip "the listener uses sb-bsd-sockets local sockets")
  #+(and sbcl unix)
  (if (not (python3))
      (skip "no /usr/bin/python3 for the client")
      (with-mechanisms (b)
        (with-tree (root)
          (let ((path (uiop:native-namestring (sub root "outside/bus"))))
            (call-with-unix-listener
             path
             (lambda ()
               (flet ((run (read network)
                        (sc:run-confined b (area-confinement root :read read :network network
                                                                  :deny-read nil)
                                         (list "/usr/bin/python3" "-c" +unix-connect-script+ path))))
                 (dolist (read '(:all :system))
                   (let ((r (run read :none)))
                     (ok (not (search "connected" (sc:sandbox-result-stdout r)))
                         (format nil "read ~(~a~), network :none: refused (~a)" read
                                 (sc:sandbox-result-stderr r)))
                     (ok (search "Error" (sc:sandbox-result-stderr r))
                         "python ran and its connect failed (not an exec failure)")))
                 (let ((r (run :all :allow)))
                   (ok (search "connected" (sc:sandbox-result-stdout r))
                       (format nil "control: NETWORK :ALLOW connects (~a)"
                               (sc:sandbox-result-stderr r))))))))))))

(deflinux truncate-outside-writable-refused
  ;; #4: on ABI ≥ 3 truncate(2) outside WRITABLE fails (below 3 the :landlock
  ;; mechanism is not offered).
  (with-mechanisms (b)
    (with-tree (root)
      (let* ((victim (uiop:native-namestring (sub root "outside/victim")))
             (r (sc:run-confined b (area-confinement root :read :all :deny-read nil)
                                 (list "/bin/sh" "-c" "echo ran; exec truncate -s 0 \"$1\"" "sh"
                                       victim))))
        (ok (uiop:string-prefix-p "ran" (sc:sandbox-result-stdout r)) (sc:sandbox-result-stderr r))
        (ok (not (eql 0 (sc:sandbox-result-exit-code r))))
        (ok (equal "original" (uiop:read-file-string victim)) "the file is intact")))))

#+(and sbcl unix)
(defun call-with-pty (fn)
  "FN on the slave path of a fresh pty (posix_openpt), master held open meanwhile."
  (let ((fd (sb-alien:alien-funcall
             (sb-alien:extern-alien "posix_openpt" (function sb-alien:int sb-alien:int))
             (logior 2 #o400))))           ; O_RDWR | O_NOCTTY
    (when (minusp fd)
      (error "posix_openpt failed"))
    (unwind-protect
         (progn
           (sb-alien:alien-funcall
            (sb-alien:extern-alien "grantpt" (function sb-alien:int sb-alien:int)) fd)
           (sb-alien:alien-funcall
            (sb-alien:extern-alien "unlockpt" (function sb-alien:int sb-alien:int)) fd)
           (funcall fn (sb-alien:alien-funcall
                        (sb-alien:extern-alien "ptsname" (function sb-alien:c-string sb-alien:int))
                        fd)))
      (sb-alien:alien-funcall
       (sb-alien:extern-alien "close" (function sb-alien:int sb-alien:int)) fd))))

(deflinux terminal-not-readable
  ;; #5 (compute-protocol 0.6.0): another terminal is the user's; no confinement
  ;; without :TERMINAL opens one, under READ :ALL or READ :SYSTEM.
  #-(and sbcl unix) (skip "the pty is made with sb-alien")
  #+(and sbcl unix)
  (with-mechanisms (b)
    (with-tree (root)
      (call-with-pty
       (lambda (slave)
         (dolist (read '(:all :system))
           (let ((r (sc:run-confined b (area-confinement root :read read :deny-read nil)
                                     (list "/bin/sh" "-c" "echo ran; exec 3<\"$1\" && echo opened"
                                           "sh" slave))))
             (ok (uiop:string-prefix-p "ran" (sc:sandbox-result-stdout r))
                 (sc:sandbox-result-stderr r))
             (ok (not (search "opened" (sc:sandbox-result-stdout r)))
                 (format nil "read ~(~a~): ~a not opened" read slave)))))))))

(defparameter +ctty-harness+
  "import os, pty, sys
argv = open(sys.argv[1], 'rb').read().split(b'\\0')[:-1]
env = dict(e.split(b'=', 1) for e in open(sys.argv[2], 'rb').read().split(b'\\0')[:-1])
pid, fd = pty.fork()
if pid == 0:
    p = os.fork()
    if p == 0:
        if sys.argv[3] == 'pgrp':
            os.setpgid(0, 0)
        os.execve(argv[0], argv, env)
    _, st = os.waitpid(p, 0)
    os._exit(os.waitstatus_to_exitcode(st))
out = b''
while True:
    try:
        d = os.read(fd, 4096)
    except OSError:
        break
    if not d:
        break
    out += d
os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors='replace'))"
  "Python: run the launch argv (file 1, NUL-separated) with exactly the env (file 2) in a
session whose controlling terminal is a fresh pty, as a non-leader (\"plain\") or as a
process-group leader (\"pgrp\", what process-protocol's process groups make); print what
it wrote on the pty.")

(defun write-nul-separated (path strings)
  (with-open-file (s path :direction :output :if-exists :supersede :external-format :utf-8)
    (dolist (x strings)
      (write-string x s)
      (write-char (code-char 0) s))))

(deflinux command-has-no-controlling-terminal
  ;; #5: the launcher's controlling terminal does not reach the command (no TIOCSTI into
  ;; it): setsid, or TIOCNOTTY for a process-group leader. tty_nr in /proc/self/stat
  ;; is 0 without a controlling terminal.
  (if (not (python3))
      (skip "no /usr/bin/python3 for the pty harness")
      (with-mechanisms (b)
        (with-tree (root)
          (sc:with-confined-launch (l b (area-confinement root :read :all :deny-read nil)
                                      '("/bin/sh" "-c" "echo tty=$(cut -d' ' -f7 /proc/self/stat)"))
            (let ((argv-file (uiop:native-namestring (sub root "argv")))
                  (env-file (uiop:native-namestring (sub root "env"))))
              (write-nul-separated argv-file (sc:confined-launch-argv l))
              (write-nul-separated env-file (mapcar (lambda (e) (format nil "~a=~a" (car e) (cdr e)))
                                                    (sc:confined-launch-env l)))
              (dolist (mode '("plain" "pgrp"))
                (let ((out (uiop:run-program (list "/usr/bin/python3" "-c" +ctty-harness+
                                                   argv-file env-file mode)
                                             :directory (sc:confined-launch-directory l)
                                             :output :string :error-output :output
                                             :ignore-error-status t)))
                  (ok (search "tty=0" out) (format nil "~a: ~a" mode out))))))))))
