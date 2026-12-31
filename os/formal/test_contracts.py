"""Run with python3 -m unittest discover -s os/formal."""
import contextlib
import tempfile
from unittest.mock import patch
import tomllib
import unittest
from pathlib import Path

import contracts


class ContractsTest(unittest.TestCase):
    def setUp(self):
        self.crates = tomllib.loads((contracts.ROOT / "contracts.toml").read_text())

    def test_open_guarantee_fails_both_commands(self):
        registry = '[example]\nkind = "planned"\nassumes = []\n[example.provides]\np = {claim = "pending", open = true}'
        with tempfile.TemporaryDirectory() as tmp, patch.object(contracts, "ROOT", Path(tmp)):
            (Path(tmp) / "contracts.toml").write_text(registry)
            for command in ("validate", "check"):
                with self.subTest(command=command), patch("sys.argv", ["contracts.py", command]):
                    with contextlib.redirect_stdout(None), self.assertRaisesRegex(ValueError, "example.p"):
                        contracts.main()

    def test_missing_provider_property(self):
        self.crates["alakir-checkpoints"]["assumes"].append("s3.unknown")
        with self.assertRaisesRegex(ValueError, "unknown s3.unknown"):
            contracts.validate(self.crates)

    def test_circular_assumption(self):
        self.crates["s3"]["assumes"].append("alakir-checkpoints.order")
        with self.assertRaisesRegex(ValueError, "cycle"):
            contracts.validate(self.crates)

    def test_evidence_required(self):
        self.crates["s3"]["provides"]["read"]["checks"] = []
        with self.assertRaisesRegex(ValueError, "s3.read"):
            contracts.validate(self.crates)

    def test_check_must_be_local_boolean(self):
        crate = self.crates["alakir-checkpoints"]
        with tempfile.TemporaryDirectory() as tmp:
            for check in ("notDeclared", "writesOK", "publish", "step"):
                with self.subTest(check=check):
                    crate["provides"]["order"]["checks"] = [check]
                    with self.assertRaisesRegex(ValueError, "expected Boolean"):
                        contracts.properties(Path(tmp), "alakir-checkpoints", crate)
