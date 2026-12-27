(in-package #:cl-stack-jwt/tests)

(deftest hs256-roundtrip
  (let* ((key (encoding-protocol:encode "secret-key-123456"))
         (claims `(("sub" . "user") ("exp" . ,(+ (unix-time) 3600))))
         (tok (encode :hs256 key claims)))
    (ok (stringp tok))
    (multiple-value-bind (c h) (decode :hs256 key tok)
      (ok (equal "user" (cdr (assoc "sub" c :test #'string=))))
      (ok (equal "HS256" (cdr (assoc "alg" h :test #'string=)))))
    (ok (equal "user" (claim tok "sub" :algorithm :hs256 :key key)))
    (ng (expired-p tok :algorithm :hs256 :key key))))

(deftest inspect-unverified
  (let* ((key (encoding-protocol:encode "k"))
         (tok (encode :hs256 key '(("hello" . "world")))))
    (ok (equal "world" (claim tok "hello" :verify nil)))
    (ok (equal "world" (cdr (assoc "hello" (claims tok :verify nil) :test #'string=))))
    (ok (equal "world" (cdr (assoc "hello" (inspect-token tok) :test #'string=))))))

(deftest expired-claim
  (let* ((key (encoding-protocol:encode "k"))
         (tok (encode :hs256 key `(("exp" . ,(- (unix-time) 10))))))
    (ok (expired-p tok :verify nil))
    (ng (expired-p tok :verify nil :leeway 60))))

(deftest expired-p-verify-hs
  "expired-p is a predicate even with :verify t (#6); bad signature still signals."
  (let* ((key (encoding-protocol:encode "secret-key-123456789012345678901234"))
         (tok (encode :hs256 key `(("some" . "old") ("exp" . ,(- (unix-time) 10))))))
    (ok (expired-p tok :verify t :algorithm :hs256 :key key))
    (ng (expired-p tok :verify t :algorithm :hs256 :key key :leeway 60))
    (ok (signals (expired-p tok :verify t :algorithm :hs256
                                :key (encoding-protocol:encode "wrong-key"))))))

(deftest expired-p-verify-rs256
  (multiple-value-bind (private public)
      (crypto-protocol:generate-key-pair :rsa-pkcs1-sha256)
    (let ((tok (encode :rs256 private `(("sub" . "user") ("exp" . ,(- (unix-time) 10))))))
      (ok (expired-p tok :verify t :algorithm :rs256 :key public))
      (ng (expired-p tok :verify t :algorithm :rs256 :key public :leeway 60))
      (ok (equal "user" (claim tok "sub" :verify nil)))
      (ok (signals (claim tok "sub" :algorithm :rs256 :key public) 'jwt-expired))
      (ok (equal "user" (claim tok "sub" :algorithm :rs256 :key public :leeway 60))))))

(deftest rs256-roundtrip
  (multiple-value-bind (sk pk)
      (crypto-protocol:generate-key-pair :rsa-pkcs1-sha256)
    (let ((tok (encode :rs256 sk '(("sub" . "rs")))))
      (multiple-value-bind (c h) (decode :rs256 pk tok)
        (ok (equal "rs" (cdr (assoc "sub" c :test #'string=))))
        (ok (equal "RS256" (cdr (assoc "alg" h :test #'string=))))))))

(deftest es256-roundtrip
  (multiple-value-bind (sk pk)
      (crypto-protocol:generate-key-pair :ecdsa-p256-sha256)
    (let ((tok (encode :es256 sk '(("sub" . "es")))))
      (ok (equal "es" (cdr (assoc "sub" (decode :es256 pk tok) :test #'string=)))))))

(deftest eddsa-roundtrip
  (multiple-value-bind (sk pk)
      (crypto-protocol:generate-key-pair :ed25519)
    (let ((tok (encode :eddsa sk '(("sub" . "ed")))))
      (ok (equal "ed" (cdr (assoc "sub" (decode :eddsa pk tok) :test #'string=)))))))

(deftest unsupported-algorithm
  (ok (signals (encode :rs384 #(1) '(("sub" . "x"))) 'error))
  (ok (signals (decode :none #(1) "a.b.c") 'error)))

;;; #18 / #20: validation vectors, frozen with tests/peers/jwt_vectors.py
;;; (PyJWT and Nimbus JOSE+JWT verdicts recorded beside each one).

(defun %fixture (name)
  (asdf:system-relative-pathname "cl-stack-jwt/tests" (format nil "tests/fixtures/~a" name)))

(defun %vectors ()
  (let ((doc (json-protocol:decode (uiop:read-file-string (%fixture "jwt-vectors.json")))))
    (coerce (gethash "vectors" doc) 'list)))

(defun %nullable (value)
  (if (eq value :null) nil value))

(defun %verdict (vec)
  (handler-case
      (progn
        (decode :hs256 (gethash "key" vec) (gethash "token" vec)
                :now (gethash "now" vec)
                :leeway (gethash "leeway" vec)
                :audience (%nullable (gethash "audience" vec))
                :issuer (%nullable (gethash "issuer" vec)))
        "ok")
    (jwt-expired () "expired")
    (jwt-not-yet-valid () "not-yet-valid")
    (jwt-invalid-audience () "audience")
    (jwt-invalid-issuer () "issuer")
    (jwt-signature-mismatch () "signature")
    (jwt-algorithm-mismatch () "algorithm")
    (jwt-malformed () "malformed")))

(deftest validation-vectors
  (let ((vectors (%vectors)))
    (ok (< 20 (length vectors)))
    (dolist (vec vectors)
      (ok (equal (gethash "expect" vec) (%verdict vec)) (gethash "name" vec)))))

;;; #21: RFC 7515 5.2 and RFC 7519 4, member names are unique.

(defun %signed (key header payload)
  "HS256 token over the JSON texts HEADER and PAYLOAD as they are."
  (flet ((b64 (octets)
           (encoding-protocol:encode octets :encoding :base64url :pad nil)))
    (let ((input (format nil "~a.~a"
                         (b64 (encoding-protocol:encode header))
                         (b64 (encoding-protocol:encode payload)))))
      (format nil "~a.~a" input
              (b64 (crypto-protocol:hmac key (encoding-protocol:encode input)
                                         :algorithm :sha256))))))

(deftest duplicate-member-names
  (let ((key (encoding-protocol:encode "secret-key-123456"))
        (header "{\"alg\":\"HS256\"}"))
    (ok (equal '(("sub" . "a")) (decode :hs256 key (%signed key header "{\"sub\":\"a\"}"))))
    (loop for (name header payload)
            in `(("claims" ,header "{\"sub\":\"a\",\"sub\":\"b\"}")
                 ("the same value" ,header "{\"sub\":\"a\",\"sub\":\"a\"}")
                 ("one name escaped" ,header "{\"exp\":1,\"\\u0065xp\":99999999999}")
                 ("inside a claim" ,header "{\"act\":{\"sub\":\"a\",\"sub\":\"b\"}}")
                 ("inside a list" ,header "{\"l\":[{\"a\":1,\"a\":2}]}")
                 ("header" "{\"alg\":\"none\",\"alg\":\"HS256\"}" "{}")
                 ("header, alg first" "{\"alg\":\"HS256\",\"alg\":\"none\"}" "{}"))
          for token = (%signed key header payload)
          do (testing name
               (ok (signals (decode :hs256 key token) 'jwt-malformed))
               (ok (signals (inspect-token token) 'jwt-malformed))))
    (testing "a binding of the json-protocol default changes nothing"
      (let ((json-protocol:*json-duplicate-keys* :last))
        (ok (signals (decode :hs256 key (%signed key header "{\"sub\":1,\"sub\":2}"))
                     'jwt-malformed))))
    (testing "the cause names the member"
      (handler-case (decode :hs256 key (%signed key header "{\"sub\":1,\"sub\":2}"))
        (jwt-malformed (e)
          (ok (search "repeats a member name" (princ-to-string e)))
          (ok (equal "sub" (json-protocol:json-duplicate-name-error-name
                            (jwt-error-cause e)))))
        (:no-error (&rest values)
          (declare (ignore values))
          (fail "accepted"))))
    (testing "ENCODE never writes a name twice"
      (ok (equal 1 (length (decode :hs256 key (encode :hs256 key '(("a" . 1) ("a" . 2))))))))))

(deftest decode-checks-exp-and-nbf
  (let* ((key (encoding-protocol:encode "secret-key-123456"))
         (now (unix-time))
         (old (encode :hs256 key `(("sub" . "u") ("exp" . ,(- now 10)))))
         (early (encode :hs256 key `(("sub" . "u") ("nbf" . ,(+ now 600))))))
    (ok (signals (decode :hs256 key old) 'jwt-expired))
    (ok (signals (decode :hs256 key early) 'jwt-not-yet-valid))
    (ok (signals (decode :hs256 key old) 'jwt-claim-error))
    (ok (equal "u" (cdr (assoc "sub" (decode :hs256 key old :leeway 60) :test #'string=))))
    (ok (decode :hs256 key old :verify-exp nil))
    (ok (decode :hs256 key early :verify-nbf nil))
    (ok (decode :hs256 key old :now (- now 20)))
    (let ((c (handler-case (decode :hs256 key old) (jwt-expired (c) c))))
      (ok (equal "exp" (jwt-claim-error-claim c)))
      (ok (stringp (princ-to-string c))))
    (ok (equal "u"
               (cdr (assoc "sub"
                           (handler-bind ((jwt-expired #'continue))
                             (decode :hs256 key old))
                           :test #'string=)))
        "continue restart accepts the token")))

(deftest accessors-verify-by-default
  (let* ((key (encoding-protocol:encode "secret-key-123456"))
         (tok (encode :hs256 key '(("sub" . "u"))))
         (h64 (subseq tok 0 (position #\. tok)))
         (forged (format nil "~a.~a.AAAA" h64
                         (encoding-protocol:encode
                          (encoding-protocol:encode "{\"sub\":\"admin\"}")
                          :encoding :base64url :pad nil))))
    (ok (signals (claims forged) 'jwt-error))
    (ok (signals (claim forged "sub") 'jwt-error))
    (ok (signals (header forged) 'jwt-error))
    (ok (signals (expired-p forged) 'jwt-error))
    (ok (signals (claim forged "sub" :algorithm :hs256 :key key) 'jwt-signature-mismatch))
    (ok (equal "admin" (claim forged "sub" :verify nil)))
    (ok (equal "u" (claim tok "sub" :algorithm :hs256 :key key)))
    (ok (equal "HS256" (cdr (assoc "alg" (header tok :algorithm :hs256 :key key)
                                   :test #'string=))))))

(deftest strict-encode-and-keys
  (let ((key (encoding-protocol:encode "secret-key-123456")))
    (ok (signals (encode :hs256 key '(("a" . 1)) :headers '(("alg" . "none"))) 'jwt-error))
    (ok (equal "at+jwt"
               (cdr (assoc "typ" (nth-value 1 (inspect-token
                                               (encode :hs256 key '(("a" . 1))
                                                       :headers '(("typ" . "at+jwt")))))
                           :test #'string=))))
    (ok (signals (encode :hs256 "" '(("a" . 1))) 'jwt-invalid-key))
    (ok (signals (decode :hs256 "" (encode :hs256 key '(("a" . 1)))) 'jwt-invalid-key))
    (ok (signals (decode :hs256 key "a.b") 'jwt-malformed))
    (ok (signals (decode :hs256 key "!!.!!.!!") 'jwt-malformed))
    (ok (signals (decode :none key "a.b.c") 'jwt-unsupported-algorithm))))

(deftest rs256-tampered-is-signature-mismatch
  (multiple-value-bind (sk pk)
      (crypto-protocol:generate-key-pair :rsa-pkcs1-sha256)
    (let* ((tok (encode :rs256 sk '(("sub" . "rs"))))
           (other (encode :rs256 sk '(("sub" . "admin"))))
           (mixed (format nil "~a.~a"
                          (subseq other 0 (position #\. other :from-end t))
                          (subseq tok (1+ (position #\. tok :from-end t))))))
      (ok (signals (decode :rs256 pk mixed) 'jwt-signature-mismatch))
      (ok (signals (decode :hs256 (encoding-protocol:encode "secret-key-123456") tok)
                   'jwt-algorithm-mismatch)))))
