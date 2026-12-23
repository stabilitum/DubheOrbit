import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("auth_config", Path(__file__).with_name("auth-config-contract.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class AuthConfigContractTests(unittest.TestCase):
    def setUp(self):
        self.hmac = "a" * 48
        self.session = "b" * 48
        self.runtime = f'identityExecutor:\n  hmacSecret: "{self.hmac}"\nbackend:\n  session:\n    sessionSecret: "{self.session}"\n'
        self.executor = {"security": {"hmacSecret": self.hmac, "sessionDigestSecret": self.session,
                                      "gatewayHmacSecret": "d" * 64}}

    def test_gateway_secret_is_separate(self):
        for value in (None, "a" * 63, "x" * 64, "a" * 64, "b" * 64):
            with self.subTest(value=value), self.assertRaises(ValueError):
                module.verify_keys("a" * 64, "b" * 64, {"security": {
                    "hmacSecret": "a" * 64, "sessionDigestSecret": "b" * 64, "gatewayHmacSecret": value,
                }})

    def test_matching_final_values(self):
        module.verify(self.runtime, self.executor)

    def test_mismatch_fails_closed(self):
        for field in ("hmacSecret", "sessionDigestSecret"):
            with self.subTest(field=field):
                executor = {"security": {**self.executor["security"], field: "c" * 48}}
                with self.assertRaises(ValueError):
                    module.verify(self.runtime, executor)

    def test_browser_fixture_uses_same_contract(self):
        runtime = {"identityExecutor": {"hmacSecret": self.hmac}, "backend": {"session": {"sessionSecret": self.session}}}
        module.verify_json(runtime, self.executor)
        runtime["backend"]["session"]["sessionSecret"] = "c" * 48
        with self.assertRaises(ValueError):
            module.verify_json(runtime, self.executor)

    def test_missing_duplicate_and_placeholder_rejected(self):
        for runtime in ("", self.runtime.replace('  hmacSecret:', f'  hmacSecret: "{self.hmac}"\n  hmacSecret:'), self.runtime.replace(self.hmac, "__GENERATED_AT_DEPLOY__")):
            with self.subTest(runtime=runtime):
                with self.assertRaises(ValueError):
                    module.verify(runtime, self.executor)


if __name__ == "__main__":
    unittest.main()
