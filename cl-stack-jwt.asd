(defsystem "cl-stack-jwt"
  :version "0.4.0"
  :description "JWT encode/decode/inspect — HS*/RS256/PS256/ES256/EdDSA via crypto-protocol"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("crypto-protocol" "secrets-protocol" "json-protocol" "json-backend-jzon" "encoding-protocol")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "jwt"))
  :in-order-to ((test-op (test-op "cl-stack-jwt/tests"))))

(defsystem "cl-stack-jwt/tests"
  :depends-on ("cl-stack-jwt" "crypto-backend-ironclad" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "jwt-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
