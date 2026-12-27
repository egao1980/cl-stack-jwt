(in-package #:cl-stack-jwt)

;;; PyJWT-shaped facade.
;;; HS* → crypto-protocol:hmac. RS256/PS256/ES256/EdDSA → crypto-protocol:sign.

;;; Conditions. JWT-ERROR is the root; handlers bind on the subtype.

(define-condition jwt-error (error)
  ((message :initarg :message :initform nil :reader jwt-error-message)
   (cause :initarg :cause :initform nil :reader jwt-error-cause))
  (:report (lambda (c s)
             (format s "JWT error: ~a" (or (jwt-error-message c) (type-of c))))))

(define-condition jwt-malformed (jwt-error) ()
  (:documentation "Not a well-formed compact JWS: segments, base64url, UTF-8, JSON or claim types."))

(define-condition jwt-unsupported-algorithm (jwt-error)
  ((algorithm :initarg :algorithm :initform nil :reader jwt-error-algorithm)))

(define-condition jwt-invalid-key (jwt-error) ()
  (:documentation "Missing, empty or wrong-typed key."))

(define-condition jwt-algorithm-mismatch (jwt-error)
  ((algorithm :initarg :algorithm :initform nil :reader jwt-error-algorithm))
  (:documentation "The header `alg` is not the algorithm the caller asked for."))

(define-condition jwt-signature-mismatch (jwt-error) ())

(define-condition jwt-claim-error (jwt-error)
  ((claim :initarg :claim :initform nil :reader jwt-claim-error-claim)
   (value :initarg :value :initform nil :reader jwt-claim-error-value))
  (:documentation "A registered claim check failed. DECODE offers CONTINUE: accept the token anyway."))

(define-condition jwt-expired (jwt-claim-error) ())
(define-condition jwt-not-yet-valid (jwt-claim-error) ())
(define-condition jwt-invalid-audience (jwt-claim-error) ())
(define-condition jwt-invalid-issuer (jwt-claim-error) ())

(defun %fail (type fmt &rest args)
  (error type :message (apply #'format nil fmt args)))

(defconstant +unix-universal-offset+ 2208988800
  "Seconds between CL universal-time epoch (1900) and Unix epoch (1970).")

(defun universal-time->unix (ut)
  (- ut +unix-universal-offset+))

(defun unix->universal-time (unix)
  (+ unix +unix-universal-offset+))

(defun unix-time ()
  (universal-time->unix (get-universal-time)))

(defun %b64url-encode (octets)
  (encoding-protocol:encode octets :encoding :base64url :pad nil))

(defun %b64url-decode (string)
  "Strict base64url (RFC 7515 2): no padding, no whitespace, canonical tail."
  (handler-case (encoding-protocol:decode string :encoding :base64url :pad nil :strict t)
    (encoding-protocol:encoding-error (e)
      (error 'jwt-malformed :message "segment is not unpadded base64url" :cause e))))

(defun %json-encode (obj)
  (json-protocol:encode obj))

(defun %json->alist (value)
  (cond
    ((hash-table-p value)
     (let ((acc '()))
       (maphash (lambda (k v)
                  (push (cons k (%json->alist v)) acc))
                value)
       (nreverse acc)))
    ((and (vectorp value) (not (stringp value)))
     (map 'vector #'%json->alist value))
    ((eq value :null) nil)
    (t value)))

(defun %json-object (octets what)
  "OCTETS (UTF-8 JSON) → alist; WHAT names the segment in errors. A repeated
member name is refused at any depth (RFC 7515 5.2, RFC 7519 4)."
  (let ((value (handler-case
                   (json-protocol:decode (encoding-protocol:decode octets :strict t)
                                         :duplicate-keys :error)
                 (encoding-protocol:encoding-error (e)
                   (error 'jwt-malformed :message (format nil "~a is not UTF-8" what) :cause e))
                 (json-protocol:json-duplicate-name-error (e)
                   (error 'jwt-malformed :message (format nil "~a repeats a member name" what)
                                         :cause e))
                 (json-protocol:json-error (e)
                   (error 'jwt-malformed :message (format nil "~a is not JSON" what) :cause e)))))
    (unless (hash-table-p value)
      (%fail 'jwt-malformed "~a is not a JSON object" what))
    (%json->alist value)))

(defun %hmac-digest (algorithm)
  (ecase algorithm
    ((:hs256 :HS256) :sha256)
    ((:hs384 :HS384) :sha384)
    ((:hs512 :HS512) :sha512)))

(defun %hmac-alg-name (algorithm)
  (ecase algorithm
    ((:hs256 :HS256) "HS256")
    ((:hs384 :HS384) "HS384")
    ((:hs512 :HS512) "HS512")))

(defun %hmac-p (algorithm)
  (member algorithm '(:hs256 :HS256 :hs384 :HS384 :hs512 :HS512)))

(defun %crypto-sig-alg (algorithm)
  "Map JWT alg → crypto-protocol signature keyword, or NIL."
  (cond
    ((member algorithm '(:rs256 :RS256)) :rsa-pkcs1-sha256)
    ((member algorithm '(:ps256 :PS256)) :rsa-pss-sha256)
    ((member algorithm '(:es256 :ES256)) :ecdsa-p256-sha256)
    ((member algorithm '(:eddsa :EdDSA :ed25519 :ED25519)) :ed25519)
    (t nil)))

(defun %jwt-alg-name (algorithm)
  (cond
    ((%hmac-p algorithm) (%hmac-alg-name algorithm))
    ((member algorithm '(:rs256 :RS256)) "RS256")
    ((member algorithm '(:ps256 :PS256)) "PS256")
    ((member algorithm '(:es256 :ES256)) "ES256")
    ((member algorithm '(:eddsa :EdDSA :ed25519 :ED25519)) "EdDSA")
    (t (string-upcase (string algorithm)))))

(defun %hmac (algorithm key octets)
  (crypto-protocol:hmac (%key-octets key) octets :algorithm (%hmac-digest algorithm)))

(defun %key-name (key)
  (if (stringp key) key (string-downcase (string key))))

(defun %key-octets (key)
  "HMAC key → octets. Empty or missing keys are refused (RFC 7518 3.2)."
  (let ((octets (typecase key
                  ((vector (unsigned-byte 8)) key)
                  (string (encoding-protocol:encode key))
                  (t (%fail 'jwt-invalid-key "HMAC key must be octets or a string, not ~a"
                            (type-of key))))))
    (when (zerop (length octets))
      (%fail 'jwt-invalid-key "empty HMAC key"))
    octets))

(defun %alist-to-hash (alist)
  (let ((h (make-hash-table :test 'equal)))
    (dolist (pair alist h)
      (setf (gethash (car pair) h) (cdr pair)))))

(defun %header-hash (algorithm headers)
  "Header object: alg from ALGORITHM (never from HEADERS), typ JWT unless HEADERS set it."
  (let ((alg (%jwt-alg-name algorithm))
        (h (make-hash-table :test 'equal)))
    (setf (gethash "typ" h) "JWT")
    (loop for (k . v) in (reverse headers)
          for name = (%key-name k)
          do (if (string= name "alg")
                 (unless (equal v alg)
                   (error 'jwt-algorithm-mismatch
                          :algorithm algorithm
                          :message (format nil "header alg ~s contradicts ~a" v alg)))
                 (setf (gethash name h) v)))
    (setf (gethash "alg" h) alg)
    h))

(defun %split-token (token)
  (unless (stringp token)
    (%fail 'jwt-malformed "token must be a string, not ~a" (type-of token)))
  (let ((parts (uiop:split-string token :separator '(#\.))))
    (unless (= (length parts) 3)
      (%fail 'jwt-malformed "expected 3 segments, got ~d" (length parts)))
    (values (first parts) (second parts) (third parts))))

(defun %check-header-alg (header algorithm)
  (let ((want (%jwt-alg-name algorithm))
        (got (%aget header "alg")))
    (unless (equal got want)
      (error 'jwt-algorithm-mismatch
             :algorithm algorithm
             :message (format nil "header alg ~s, expected ~a" got want)))))

(defun %verify-token (algorithm key token)
  "Check the header alg and the signature → (values claims header)."
  (unless (or (%hmac-p algorithm) (%crypto-sig-alg algorithm))
    (%unsupported-algorithm algorithm))
  (when (null key)
    (%fail 'jwt-invalid-key "no key"))
  (multiple-value-bind (h64 p64 s64) (%split-token token)
    (let ((header (%json-object (%b64url-decode h64) "header"))
          (sig (%b64url-decode s64))
          (input (encoding-protocol:encode (format nil "~a.~a" h64 p64))))
      (%check-header-alg header algorithm)
      (if (%hmac-p algorithm)
          (unless (secrets-protocol:constant-time-equal (%hmac algorithm key input) sig)
            (%fail 'jwt-signature-mismatch "signature mismatch"))
          (handler-case
              (crypto-protocol:verify input sig :algorithm (%crypto-sig-alg algorithm) :key key)
            (crypto-protocol:crypto-authentication-error (e)
              (error 'jwt-signature-mismatch :message "signature mismatch" :cause e))))
      (values (%json-object (%b64url-decode p64) "payload") header))))

(defun %encode-token (algorithm key claims headers)
  (let* ((h64 (%b64url-encode (encoding-protocol:encode
                               (%json-encode (%header-hash algorithm headers)))))
         (p64 (%b64url-encode (encoding-protocol:encode
                               (%json-encode (%alist-to-hash claims)))))
         (input (encoding-protocol:encode (format nil "~a.~a" h64 p64)))
         (sig (if (%hmac-p algorithm)
                  (%hmac algorithm key input)
                  (crypto-protocol:sign input :algorithm (%crypto-sig-alg algorithm) :key key))))
    (format nil "~a.~a.~a" h64 p64 (%b64url-encode sig))))

(defun %claim-fail (type claim value fmt &rest args)
  (restart-case (error type :claim claim :value value :message (apply #'format nil fmt args))
    (continue ()
      :report (lambda (s) (format s "Accept the token despite its ~a claim." claim))
      nil)))

(defun %numeric-date (claims name)
  "NumericDate claim NAME in whole seconds (truncated, as PyJWT and Nimbus do), or NIL."
  (let ((v (%aget claims name)))
    (cond ((null v) nil)
          ((realp v) (values (floor v)))
          (t (%fail 'jwt-malformed "~a must be a number, not ~s" name v)))))

(defun %audience-list (value)
  (cond ((stringp value) (list value))
        ((vectorp value) (coerce value 'list))
        ((listp value) value)))

(defun %check-claims (claims &key leeway now audience issuer verify-exp verify-nbf)
  (when verify-exp
    (let ((exp (%numeric-date claims "exp")))
      (when (and exp (>= now (+ exp leeway)))
        (%claim-fail 'jwt-expired "exp" exp "expired at ~d (now ~d, leeway ~a)" exp now leeway))))
  (when verify-nbf
    (let ((nbf (%numeric-date claims "nbf")))
      (when (and nbf (> nbf (+ now leeway)))
        (%claim-fail 'jwt-not-yet-valid "nbf" nbf "not valid before ~d (now ~d, leeway ~a)"
                     nbf now leeway))))
  (when audience
    (let ((aud (%aget claims "aud")))
      (unless (intersection (%audience-list audience) (%audience-list aud) :test #'equal)
        (%claim-fail 'jwt-invalid-audience "aud" aud "aud ~s does not include ~s" aud audience))))
  (when issuer
    (let ((iss (%aget claims "iss")))
      (unless (equal iss issuer)
        (%claim-fail 'jwt-invalid-issuer "iss" iss "iss ~s, expected ~s" iss issuer)))))

(defun %unsupported-algorithm (algorithm)
  (error 'jwt-unsupported-algorithm
         :algorithm algorithm
         :message (format nil "unsupported algorithm ~s (HS256/384/512, RS256, PS256, ES256, EdDSA)"
                          algorithm)))

(defun encode (algorithm key claims &key headers)
  "Sign CLAIMS (alist) with ALGORITHM/KEY → compact JWT string.
   HEADERS (alist) adds header members; `alg` always comes from ALGORITHM
   (a contradicting one signals JWT-ALGORITHM-MISMATCH)."
  (unless (or (%hmac-p algorithm) (%crypto-sig-alg algorithm))
    (%unsupported-algorithm algorithm))
  (%encode-token algorithm key claims headers))

(defun decode (algorithm key token &key (leeway 0) (now (unix-time)) audience issuer
                                     (verify-exp t) (verify-nbf t))
  "Verify and decode TOKEN → (values claims-alist header-alist).
   Checks: header alg = ALGORITHM, signature, then `exp` and `nbf` against NOW
   (Unix seconds) with LEEWAY seconds of clock skew. AUDIENCE (string or list)
   requires a matching `aud`; ISSUER requires `iss`. VERIFY-EXP / VERIFY-NBF NIL
   skip those checks. Signals JWT-ERROR subtypes; a failed claim check offers
   CONTINUE (accept the token anyway)."
  (check-type leeway (real 0))
  (check-type now real)
  (multiple-value-bind (claims header) (%verify-token algorithm key token)
    (%check-claims claims :leeway leeway :now now :audience audience :issuer issuer
                          :verify-exp verify-exp :verify-nbf verify-nbf)
    (values claims header)))

(defun %decode-options (options)
  (loop for (k v) on options by #'cddr
        unless (member k '(:verify :algorithm :key))
          append (list k v)))

(defun %read-token (token options)
  "DECODE TOKEN with the :ALGORITHM / :KEY in OPTIONS, or INSPECT-TOKEN when :VERIFY NIL."
  (destructuring-bind (&key (verify t) algorithm key &allow-other-keys) options
    (cond ((not verify) (inspect-token token))
          ((or (null algorithm) (null key))
           (%fail 'jwt-invalid-key
                  "pass :algorithm and :key to verify the token, or :verify nil to read it unverified"))
          (t (apply #'decode algorithm key token (%decode-options options))))))

(defun inspect-token (token)
  "Decode WITHOUT verifying anything → (values claims header signature-octets).
   Only for reading a token you do not trust yet (e.g. its `kid`)."
  (multiple-value-bind (h64 p64 s64) (%split-token token)
    (values (%json-object (%b64url-decode p64) "payload")
            (%json-object (%b64url-decode h64) "header")
            (%b64url-decode s64))))

(defun claims (token &rest options &key (verify t) algorithm key &allow-other-keys)
  "Verified claims alist: needs :ALGORITHM and :KEY; other OPTIONS go to DECODE.
   :VERIFY NIL reads the token unverified (INSPECT-TOKEN)."
  (declare (ignore verify algorithm key))
  (nth-value 0 (%read-token token options)))

(defun header (token &rest options &key (verify t) algorithm key &allow-other-keys)
  "Verified header alist; options as CLAIMS."
  (declare (ignore verify algorithm key))
  (nth-value 1 (%read-token token options)))

(defun %aget (alist key)
  (cdr (assoc key alist :test #'equal)))

(defun claim (token claim-name &rest options &key &allow-other-keys)
  "Single claim (string name) from TOKEN, or NIL; options as CLAIMS."
  (%aget (apply #'claims token options) claim-name))

(defun expired-p (token &rest options &key (leeway 0) (verify t) algorithm key
                                        (now (unix-time)) &allow-other-keys)
  "T if `exp` is present and NOW >= exp + LEEWAY (Unix seconds).
   Verifies the signature like CLAIMS (:VERIFY NIL to skip) but never signals
   for the time claims: expiry is this predicate's answer."
  (declare (ignore verify algorithm key))
  (let* ((claims (%read-token token (list* :verify-exp nil :verify-nbf nil :now now
                                           :leeway leeway options)))
         (exp (%numeric-date claims "exp")))
    (and exp (>= now (+ exp leeway)))))
