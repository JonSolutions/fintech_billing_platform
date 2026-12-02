"""Automated behavioral, contract, and AST verification suite."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import hmac
import importlib.util
import re
import unittest
from pathlib import Path
from typing import Any, Optional


class TestStripeHandlerRegressionSuite(unittest.TestCase):
    MODULE_REL_PATH = 'webhooks/stripe_handler.py'

    def _module_path(self) -> Path:
        return Path(__file__).resolve().parent.parent / self.MODULE_REL_PATH

    def _load_target_module(self) -> Optional[Any]:
        mod_path = self._module_path()
        if not mod_path.is_file() or mod_path.suffix != '.py':
            return None
        src = mod_path.read_text(encoding='utf-8', errors='replace')
        if not src.strip():
            return None
        spec = importlib.util.spec_from_file_location(f'_devsim_under_test_{mod_path.stem}', mod_path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except ImportError as exc:
            self.skipTest(f'Optional external dependency unavailable: {exc}')
        return module

    def test_regression_syntax_and_compile(self) -> None:
        mod_path = self._module_path()
        if mod_path.is_file() and mod_path.suffix == '.py':
            src = mod_path.read_text(encoding='utf-8', errors='replace')
            if src.strip():
                tree = ast.parse(src)
                compile(src, str(mod_path), 'exec')
                self.assertIsInstance(tree, ast.Module)

    def test_regression_verify_stripe_webhook_signature_valid_and_tampered_signatures(self) -> None:
        mod = self._load_target_module()
        if mod is None:
            self.skipTest('Target module not yet written to disk')
        payload = b'{"event":"invoice.paid","amount":4200}'
        secret = 'whsec_test_signing_key'
        valid_sig = hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()
        self.assertTrue(asyncio.run(mod.verify_stripe_webhook_signature(payload, valid_sig, secret)), 'verify_stripe_webhook_signature rejected a valid HMAC-SHA256 signature')
        self.assertFalse(asyncio.run(mod.verify_stripe_webhook_signature(payload, 'tampered_sig', secret)), 'verify_stripe_webhook_signature accepted a tampered signature')

    def test_regression_build_webhook_ack_contract_and_guards(self) -> None:
        mod = self._load_target_module()
        if mod is None:
            self.skipTest('Target module not yet written to disk')
        result = mod.build_webhook_ack('evt_event_id_001', True)
        self.assertIsNotNone(result, 'Expected structured return payload, got None')
        self.assertIsInstance(result, dict)
        self.assertIn('event_id', result)
        self.assertIn('verified', result)
        self.assertIn('status', result)
        self.assertEqual(result['status'], 200)
        with self.assertRaises(ValueError):
            mod.build_webhook_ack('', False)

    def test_regression_security_hygiene(self) -> None:
        mod_path = self._module_path()
        if not mod_path.is_file():
            return
        src = mod_path.read_text(encoding='utf-8', errors='replace')
        leaked = re.findall(r'(?:AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{24}|ghp_[0-9a-zA-Z]{36}|-----BEGIN RSA PRIVATE KEY-----)', src)
        self.assertEqual(leaked, [], f'Hardcoded secret detected in {self.MODULE_REL_PATH}')
        if mod_path.suffix == '.py' and src.strip():
            tree = ast.parse(src)
            bad_calls = [
                getattr(n.func, 'id', '')
                for n in ast.walk(tree)
                if isinstance(n, ast.Call) and getattr(n.func, 'id', '') in ('eval', 'exec')
            ]
            self.assertEqual(bad_calls, [], f'Unsafe dynamic execution sink: {bad_calls}')


if __name__ == '__main__':
    unittest.main(verbosity=2)
