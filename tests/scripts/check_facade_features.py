#!/usr/bin/env python3
"""Keep the features of the `bluequic` facade in step with the crates behind it.

The facade holds no code: it re-exports `bluequic-core` and, behind optional
dependencies, the project's other library crates. A feature added to one of
those crates is easy to forget here. This check reads the manifests and fails
unless:

- every feature of a crate behind the facade, except those in `NOT_OFFERED`,
  exists in the facade under the same name and turns the crate's feature on;
- an optional crate's feature is named weakly (`crate?/feature`) unless the
  facade feature enables the crate (`dep:crate`, directly or through another
  facade feature);
- a facade feature turns on no feature of another name, and none that
  `NOT_OFFERED` names;
- the facade's default set holds the default set of every crate behind it,
  and nothing else but features that enable a crate in `DEFAULT_CRATES`;
- every optional crate is enabled by a facade feature;
- the facade takes the crates behind it without their default features.

It checks the manifests only, not that the crates build with every set of
features. The rules follow the check of the same name in browntls.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path


FACADE = "bluequic"
CORE = "bluequic-core"
# Optional crates that a default feature may enable: QUIC needs a TLS session.
DEFAULT_CRATES = {"bluequic-tls"}
# Features the facade deliberately does not offer.
NOT_OFFERED = {
    "testing": "a handshake without security, for tests only",
}


def _load(repo_root: Path, name: str) -> dict:
    with (repo_root / "crates" / name / "Cargo.toml").open("rb") as manifest:
        return tomllib.load(manifest)


def _reachable(features: dict[str, list[str]], start: str) -> set[str]:
    """Every entry `start` lists, following the facade's own feature names."""
    seen: set[str] = set()
    pending = [start]
    while pending:
        for item in features.get(pending.pop(), []):
            if item not in seen:
                seen.add(item)
                pending.append(item)
    return seen


def _without_defaults(entry: object, workspace_entry: object) -> bool:
    """Whether a dependency entry leaves the dependency's defaults off."""
    if not isinstance(entry, dict):
        return False
    if "default-features" in entry:
        return entry["default-features"] is False
    return (
        entry.get("workspace") is True
        and isinstance(workspace_entry, dict)
        and workspace_entry.get("default-features") is False
    )


def check(repo_root: Path) -> list[str]:
    """Returns what is out of step between the facade and the crates behind it."""
    facade = _load(repo_root, FACADE)
    with (repo_root / "Cargo.toml").open("rb") as manifest:
        workspace = tomllib.load(manifest)["workspace"].get("dependencies", {})
    features: dict[str, list[str]] = facade.get("features", {})
    dependencies: dict[str, object] = facade.get("dependencies", {})
    if CORE not in dependencies:
        return [f"`{CORE}` is not a dependency"]
    behind = {name: _load(repo_root, name).get("features", {}) for name in dependencies}
    optional = {
        name
        for name, entry in dependencies.items()
        if isinstance(entry, dict) and entry.get("optional") is True
    }
    found: list[str] = []

    for crate, table in behind.items():
        if not _without_defaults(dependencies[crate], workspace.get(crate)):
            found.append(f"dependency `{crate}` must set `default-features = false`")
        if crate in optional and not any(f"dep:{crate}" in items for items in features.values()):
            found.append(f"no feature enables the optional dependency `{crate}`")
        for feature in table:
            if feature == "default" or feature in NOT_OFFERED:
                continue
            if feature not in features:
                found.append(f"feature `{feature}` of `{crate}` is missing")
            elif not {f"{crate}/{feature}", f"{crate}?/{feature}"} & set(features[feature]):
                found.append(f"feature `{feature}` does not enable the one of `{crate}`")

    for feature, items in features.items():
        if feature in NOT_OFFERED:
            found.append(f"feature `{feature}` is offered although `NOT_OFFERED` names it")
        for item in items:
            crate, slash, target = item.partition("/")
            weak = crate.endswith("?")
            crate = crate.removesuffix("?")
            if not slash or crate not in behind:
                continue
            if target != feature:
                found.append(f"feature `{feature}` enables `{item}`, a feature of another name")
            enabled = f"dep:{crate}" in _reachable(features, feature)
            if crate in optional and not weak and not enabled:
                found.append(f"feature `{feature}` pulls in `{crate}`: use `{crate}?/{target}`")

    default = set(features.get("default", []))
    expected = {feature for table in behind.values() for feature in table.get("default", [])}
    for feature in expected - default:
        found.append(f"default feature `{feature}` of a crate behind is not a default")
    for feature in default:
        enables = {crate for crate in optional if f"dep:{crate}" in _reachable(features, feature)}
        for crate in enables - DEFAULT_CRATES:
            found.append(f"default feature `{feature}` enables the optional `{crate}`")
        if feature not in expected and not enables & DEFAULT_CRATES:
            found.append(f"default feature `{feature}` is not a default of a crate behind")
    return sorted(found)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n", maxsplit=1)[0])
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository root (defaults to the script's repository)",
    )
    args = parser.parse_args(argv)
    try:
        found = check(args.repo_root.resolve())
    except (OSError, ValueError, KeyError) as error:
        print(f"facade feature check could not start: {error}", file=sys.stderr)
        return 2
    for message in found:
        print(f"crates/{FACADE}/Cargo.toml: {message}", file=sys.stderr)
    if found:
        return 1
    print(f"validated the features of `{FACADE}` against the crates behind it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
