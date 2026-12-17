#!/usr/bin/env python3
"""Generate tests/fixtures/jwt-vectors.json: HS256 validation vectors.

Each vector: token, key, now, leeway, audience, issuer; then the verdict of
PyJWT and of Nimbus JOSE+JWT (Java). The Lisp test compares its own verdict
with `expect` and records the peers.

Run from the repo root:
  mvn -q dependency:get -Dartifact=com.nimbusds:nimbus-jose-jwt:10.6
  uv run --with pyjwt==2.15.1 python tests/peers/jwt_vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import jwt
import jwt.api_jwt

KEY = b"0123456789abcdef0123456789abcdef"
NOW = 1700000000
HS256 = {"alg": "HS256", "typ": "JWT"}
HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "fixtures" / "jwt-vectors.json"
NIMBUS = Path.home() / ".m2/repository/com/nimbusds/nimbus-jose-jwt/10.6/nimbus-jose-jwt-10.6.jar"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def seg(text: str) -> str:
    return b64(text.encode())


def sign(h64: str, p64: str, key: bytes = KEY) -> str:
    si = f"{h64}.{p64}".encode()
    return f"{h64}.{p64}.{b64(hmac.new(key, si, hashlib.sha256).digest())}"


def tok(claims, header=HS256) -> str:
    return sign(seg(json.dumps(header, separators=(",", ":"))),
                seg(json.dumps(claims, separators=(",", ":"))))


def vectors():
    good = tok({"sub": "u"})
    v = []

    def add(name, token, expect, *, leeway=0, audience=None, issuer=None, note=""):
        v.append({"name": name, "token": token, "key": KEY.decode(), "now": NOW,
                  "leeway": leeway, "audience": audience, "issuer": issuer,
                  "expect": expect, "note": note})

    add("valid", tok({"sub": "u", "exp": NOW + 3600, "nbf": NOW - 10}), "ok")
    add("no-time-claims", good, "ok")
    add("exp-past", tok({"sub": "u", "exp": NOW - 1}), "expired")
    add("exp-equals-now", tok({"sub": "u", "exp": NOW}), "expired",
        note="RFC 7519 4.1.4: now must be before exp")
    add("exp-past-within-leeway", tok({"sub": "u", "exp": NOW - 30}), "ok", leeway=60)
    add("exp-past-beyond-leeway", tok({"sub": "u", "exp": NOW - 90}), "expired", leeway=60)
    add("exp-fraction", tok({"sub": "u", "exp": NOW + 0.5}), "expired",
        note="NumericDate truncated to whole seconds, as PyJWT and Nimbus do")
    add("exp-string", tok({"sub": "u", "exp": str(NOW + 3600)}), "malformed",
        note="RFC 7519 2: NumericDate is a JSON number")
    add("nbf-future", tok({"sub": "u", "nbf": NOW + 10}), "not-yet-valid")
    add("nbf-equals-now", tok({"sub": "u", "nbf": NOW}), "ok",
        note="RFC 7519 4.1.5: valid from nbf on; Nimbus refuses with no clock skew")
    add("nbf-future-within-leeway", tok({"sub": "u", "nbf": NOW + 30}), "ok", leeway=60)
    add("exp-and-nbf-bad", tok({"sub": "u", "exp": 1000, "nbf": 99999999999}), "expired")
    add("iat-future", tok({"sub": "u", "iat": NOW + 3600}), "ok",
        note="iat is not a validity bound (RFC 7519 4.1.6); PyJWT refuses, Nimbus accepts")
    add("aud-match", tok({"sub": "u", "aud": "api"}), "ok", audience="api")
    add("aud-list-match", tok({"sub": "u", "aud": ["x", "api"]}), "ok", audience="api")
    add("aud-mismatch", tok({"sub": "u", "aud": "other"}), "audience", audience="api")
    add("aud-missing", good, "audience", audience="api")
    add("iss-match", tok({"sub": "u", "iss": "idp"}), "ok", issuer="idp")
    add("iss-mismatch", tok({"sub": "u", "iss": "evil"}), "issuer", issuer="idp")
    add("bad-signature", good[: good.rindex(".")] + ".AAAA", "signature")
    add("signature-padded", good + "=", "malformed")
    add("signature-newline", good + "\n", "malformed")
    add("header-padded", good.replace(".", "=.", 1), "malformed")
    add("two-segments", good[: good.rindex(".")], "malformed")
    add("header-alg-none", tok({"sub": "u"}, {"alg": "none", "typ": "JWT"}), "algorithm")
    add("header-alg-hs512", tok({"sub": "u"}, {"alg": "HS512", "typ": "JWT"}), "algorithm")
    add("payload-not-object", sign(seg(json.dumps(HS256, separators=(",", ":"))), seg("[1]")),
        "malformed")
    add("duplicate-claims",
        sign(seg(json.dumps(HS256, separators=(",", ":"))), seg('{"sub":"a","sub":"b"}')),
        "malformed", note="RFC 7515 5.2 / 7519 4; needs json-protocol#57")
    return v


class FixedNow(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime.fromtimestamp(NOW, tz=timezone.utc)


def pyjwt_verdict(vec) -> str:
    jwt.api_jwt.datetime = FixedNow
    kwargs = {"algorithms": ["HS256"], "leeway": vec["leeway"]}
    if vec["audience"]:
        kwargs["audience"] = vec["audience"]
    if vec["issuer"]:
        kwargs["issuer"] = vec["issuer"]
    try:
        jwt.decode(vec["token"], vec["key"].encode(), **kwargs)
        return "ok"
    except jwt.ExpiredSignatureError:
        return "expired"
    except jwt.ImmatureSignatureError:
        return "not-yet-valid"
    except (jwt.InvalidAudienceError, jwt.MissingRequiredClaimError):
        return "audience"
    except jwt.InvalidIssuerError:
        return "issuer"
    except jwt.InvalidSignatureError:
        return "signature"
    except jwt.InvalidAlgorithmError:
        return "algorithm"
    except jwt.InvalidTokenError:
        return "malformed"


def nimbus_verdicts(vecs) -> dict:
    src = HERE / "JwtVectors.java"
    tmp = OUT.with_suffix(".tmp.json")
    tmp.write_text(json.dumps(vecs))
    try:
        out = subprocess.run(["java", "-cp", str(NIMBUS), str(src), str(tmp)],
                             check=True, capture_output=True, text=True).stdout
    finally:
        os.unlink(tmp)
    return json.loads(out)


def main() -> None:
    vecs = vectors()
    java = nimbus_verdicts(vecs)
    for vec in vecs:
        vec["pyjwt"] = pyjwt_verdict(vec)
        vec["java"] = java[vec["name"]]
    OUT.write_text(json.dumps({"generator": "tests/peers/jwt_vectors.py",
                               "pyjwt": jwt.__version__,
                               "java": "nimbus-jose-jwt 10.6",
                               "vectors": vecs}, indent=1) + "\n")
    agree = sum(1 for x in vecs if x["pyjwt"] == x["expect"])
    jagree = sum(1 for x in vecs if x["java"] == x["expect"])
    print(f"{len(vecs)} vectors; PyJWT agrees {agree}, Nimbus agrees {jagree}", file=sys.stderr)
    for x in vecs:
        if x["pyjwt"] != x["expect"] or x["java"] != x["expect"]:
            print(f"  {x['name']}: expect {x['expect']} pyjwt {x['pyjwt']} java {x['java']}",
                  file=sys.stderr)


if __name__ == "__main__":
    main()
