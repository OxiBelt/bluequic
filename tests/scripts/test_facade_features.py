"""Tests of the facade feature check against small workspaces."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import check_facade_features


WORKSPACE = """
[workspace.dependencies]
bluequic-core = { path = "crates/bluequic-core", default-features = false }
bluequic-tls = { path = "crates/bluequic-tls", default-features = false }
bluequic-tokio = { path = "crates/bluequic-tokio", default-features = false }
"""
CORE = """
[features]
default = ["std"]
std = []
testing = []
"""
TLS = """
[features]
default = ["std"]
std = ["bluequic-core/std"]
"""
TOKIO = """
[features]
default = []
tls = []
"""
FACADE = """
[features]
default = ["std", "tls"]
std = ["bluequic-core/std", "bluequic-tls?/std"]
tls = ["dep:bluequic-tls", "bluequic-tokio?/tls"]
tokio = ["std", "dep:bluequic-tokio"]
[dependencies]
bluequic-core = { workspace = true }
bluequic-tls = { workspace = true, optional = true }
bluequic-tokio = { workspace = true, optional = true }
"""


class FacadeFeatures(unittest.TestCase):
    def check(self, core: str = CORE, facade: str = FACADE) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text(WORKSPACE)
            crates = {
                "bluequic": facade,
                "bluequic-core": core,
                "bluequic-tls": TLS,
                "bluequic-tokio": TOKIO,
            }
            for name, manifest in crates.items():
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text(manifest)
            return check_facade_features.check(root)

    def assert_reports(self, found: list[str], text: str) -> None:
        self.assertTrue(any(text in message for message in found), found)

    def test_accepts_a_facade_in_step(self) -> None:
        self.assertEqual(self.check(), [])

    def test_reports_a_missing_feature(self) -> None:
        found = self.check(core=CORE + "extra = []\n")
        self.assert_reports(found, "`extra` of `bluequic-core` is missing")

    def test_reports_a_feature_that_is_not_passed_on(self) -> None:
        found = self.check(facade=FACADE.replace(', "bluequic-tls?/std"', ""))
        self.assert_reports(found, "`std` does not enable the one of `bluequic-tls`")

    def test_reports_a_strong_reference_to_an_optional_crate(self) -> None:
        found = self.check(facade=FACADE.replace("bluequic-tls?/std", "bluequic-tls/std"))
        self.assert_reports(found, "use `bluequic-tls?/std`")

    def test_reports_an_offered_testing_feature(self) -> None:
        facade = FACADE.replace("[dependencies]", 'testing = ["bluequic-core/testing"]\n[dependencies]')
        self.assert_reports(self.check(facade=facade), "`NOT_OFFERED` names it")

    def test_reports_a_default_that_enables_the_io_crate(self) -> None:
        found = self.check(facade=FACADE.replace('["std", "tls"]', '["std", "tls", "tokio"]'))
        self.assert_reports(found, "`tokio` enables the optional `bluequic-tokio`")

    def test_reports_dependency_defaults(self) -> None:
        facade = FACADE.replace("bluequic-core = { workspace = true }", 'bluequic-core = "1"')
        self.assert_reports(self.check(facade=facade), "must set `default-features = false`")


if __name__ == "__main__":
    unittest.main()
