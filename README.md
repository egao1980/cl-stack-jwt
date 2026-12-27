# cl-stack-jwt

PyJWT-shaped JWT encode/decode/inspect.

- **HS256 / HS384 / HS512** → [`crypto-protocol:hmac`](https://github.com/egao1980/crypto-protocol)
- **RS256 / PS256 / ES256 / EdDSA** → [`crypto-protocol:sign`](https://github.com/egao1980/crypto-protocol) / `verify`

Package: `cl-stack-jwt` (nick `stack-jwt`). **OCI: 0.4.2.** JSON via `json-protocol`; octets via `encoding-protocol`.

Not an HTTP auth helper — bearer get/refresh/401 →
[`cl-stack-oauth2`](https://github.com/egao1980/cl-stack-oauth2).

## Install

```lisp
(cl-repo:load-system "crypto-backend-ironclad" :version "0.2.0")
(cl-repo:load-system "cl-stack-jwt" :version "0.4.2")
```

## Usage

```lisp
(defvar *key* (encoding-protocol:encode "secret-key-123456"))

(stack-jwt:encode :hs256 *key* '(("sub" . "u") ("exp" . 9999999999)))
(stack-jwt:decode :hs256 *key* token)              ; => claims, header
(stack-jwt:decode :hs256 *key* token :leeway 60    ; clock skew, seconds
                  :audience "api" :issuer "idp")
(stack-jwt:claim token "sub" :algorithm :hs256 :key *key*)
(stack-jwt:expired-p token :algorithm :hs256 :key *key* :leeway 60)
(stack-jwt:inspect-token token)                    ; NO verify → claims, header, sig
```

`decode` checks, in order: header `alg` equals the algorithm you pass, the signature,
`exp` (now < exp + leeway), `nbf` (nbf <= now + leeway), then `aud` / `iss` when asked.
`:verify-exp nil` / `:verify-nbf nil` skip the time checks; `:now` sets the clock.
Segments must be unpadded base64url; empty HMAC keys are refused.
A member name that comes twice, in the header, the claims or an object inside them, is
`jwt-malformed` (0.4.2; RFC 7515 5.2, RFC 7519 4). Before, the last one won. PyJWT still
accepts such tokens, Nimbus refuses them.

`claims`, `claim`, `header` and `expired-p` verify by default: they need
`:algorithm` and `:key`. `:verify nil` reads the token unverified.

### Conditions

All are `jwt-error` (`jwt-error-message`, `jwt-error-cause`):

- `jwt-malformed`, `jwt-unsupported-algorithm`, `jwt-invalid-key`
- `jwt-algorithm-mismatch`, `jwt-signature-mismatch`
- `jwt-claim-error` (`jwt-claim-error-claim`, `-value`): `jwt-expired`, `jwt-not-yet-valid`,
  `jwt-invalid-audience`, `jwt-invalid-issuer`. `decode` offers `continue` (accept the token).

### Changes in 0.4.0

- `decode` checks `exp` / `nbf` by default (was signature only). Pass `:leeway`, `:now`, or `:verify-exp nil`.
- `claims` / `claim` / `header` / `expired-p` verify by default; old unverified calls need `:verify nil`.
- Strict parsing; typed conditions instead of `simple-error`; `alg` in `:headers` cannot override the algorithm.

Reference vectors: `tests/fixtures/jwt-vectors.json`, made by `tests/peers/jwt_vectors.py`
with PyJWT and Nimbus JOSE+JWT verdicts beside each.

## License

MIT
