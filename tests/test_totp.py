"""Run with: python -m unittest discover tests"""
import base64
import unittest

import totp

RFC_KEY = b"12345678901234567890"  # SHA-1 key from RFC 6238, Appendix B
RFC_VECTORS = [  # (Unix time, expected 8-digit TOTP)
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


class TotpTest(unittest.TestCase):
    def test_rfc6238_vectors(self):
        for t, expected in RFC_VECTORS:
            self.assertEqual(totp.code_at(RFC_KEY, t // 30, digits=8), expected, t)

    def test_matching_step_window_and_replay(self):
        secret = base64.b32encode(RFC_KEY).decode()
        now = 1111111111
        step = now // 30
        code = totp.code_at(RFC_KEY, step)
        self.assertEqual(totp.matching_step(secret, code, None, now), step)
        self.assertEqual(totp.matching_step(secret, code, None, now + 30), step)  # one step late: ok
        self.assertIsNone(totp.matching_step(secret, code, None, now + 90))      # too late
        self.assertIsNone(totp.matching_step(secret, code, step, now))           # replay
        self.assertIsNone(totp.matching_step(secret, "12345", None, now))        # wrong length

    def test_provisioning_uri(self):
        uri = totp.provisioning_uri("ABC", "alice@mfa.local")
        self.assertTrue(uri.startswith("otpauth://totp/MFA%20Service%3Aalice%40mfa.local?"))
        self.assertIn("secret=ABC", uri)


if __name__ == "__main__":
    unittest.main()
