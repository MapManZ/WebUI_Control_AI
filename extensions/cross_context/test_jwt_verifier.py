"""Cryptographic bearer-token verification tests (local test keys, no real IdP)."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from cross_context_http import JWTVerifier


class LocalJwks:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, _):
        return SimpleNamespace(key=self.key)


class JWTVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public = cls.private.public_key()
        cls.issuer = "https://issuer.test.invalid"
        cls.audience = "https://mcp.test.invalid/mcp"

    def token(self, **overrides):
        claims = {
            "iss": self.issuer,
            "sub": "account-id",
            "aud": self.audience,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=3),
            "client_id": "chatgpt-plugin",
            "scope": "cross_context.read cross_context.write",
        }
        claims.update(overrides)
        return jwt.encode(claims, self.private, algorithm="RS256", headers={"kid": "local-only"})

    def verifier(self):
        verifier = JWTVerifier(
            self.issuer, self.audience, "https://issuer.test.invalid/.well-known/jwks.json"
        )
        verifier.jwks = LocalJwks(self.public)
        return verifier

    def test_verified_signed_token_binds_principal(self):
        access = asyncio.run(self.verifier().verify_token(self.token()))
        self.assertIsNotNone(access)
        self.assertEqual(access.subject, "account-id")
        self.assertEqual(access.client_id, "chatgpt-plugin")
        self.assertEqual(access.scopes, ["cross_context.read", "cross_context.write"])
        self.assertEqual(access.resource, self.audience)

    def test_wrong_audience_rejected(self):
        self.assertIsNone(asyncio.run(self.verifier().verify_token(
            self.token(aud="https://other.test.invalid")
        )))

    def test_wrong_issuer_rejected(self):
        self.assertIsNone(asyncio.run(self.verifier().verify_token(
            self.token(iss="https://other-issuer.test.invalid")
        )))

    def test_expired_token_rejected(self):
        self.assertIsNone(asyncio.run(self.verifier().verify_token(
            self.token(exp=datetime.now(timezone.utc) - timedelta(minutes=10))
        )))

    def test_wrong_signature_rejected(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        signed = jwt.encode({
            "iss": self.issuer,
            "sub": "account-id",
            "aud": self.audience,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=3),
            "client_id": "chatgpt-plugin",
        }, other, algorithm="RS256")
        self.assertIsNone(asyncio.run(self.verifier().verify_token(signed)))

    def test_missing_client_id_rejected(self):
        self.assertIsNone(asyncio.run(self.verifier().verify_token(
            self.token(client_id=None)
        )))

    def test_missing_expiration_rejected(self):
        self.assertIsNone(asyncio.run(self.verifier().verify_token(
            self.token(exp=None)
        )))

    def test_ambiguous_binding_components_rejected(self):
        for overrides in ({"client_id": "a|b"}, {"sub": "a|b"}):
            with self.subTest(overrides=overrides):
                self.assertIsNone(asyncio.run(self.verifier().verify_token(self.token(**overrides))))

    def test_malformed_numeric_claims_fail_closed(self):
        for expiry in (float("inf"), float("nan"), "not-a-number", True, 10**400):
            with self.subTest(expiry=expiry):
                self.assertIsNone(asyncio.run(self.verifier().verify_token(self.token(exp=expiry))))

    def test_malformed_token_rejected(self):
        self.assertIsNone(asyncio.run(self.verifier().verify_token("not.jwt")))


if __name__ == "__main__":
    unittest.main()
