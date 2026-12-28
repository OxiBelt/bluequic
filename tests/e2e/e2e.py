#!/usr/bin/env python3
"""End-to-end tests of bluequic against real OCSP responders, in Docker.

Every side of a connection runs in a container of its own on a network of the
run: a bluequic client, a bluequic server, and the responder that knows the
status of their certificates. README.md describes the matrix and the
scenarios.

    python3 tests/e2e/e2e.py build --arch amd64
    python3 tests/e2e/e2e.py run --arch amd64 --suite openssl

The structure follows the Docker end-to-end harness of browntls.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path

E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parents[1]

LABEL = "org.oxibelt.bluequic-e2e.run"
SHARE = "/usr/local/share/bluequic-e2e"
SERVER = "quic-server"
PORT = 4433
MESSAGE = "bluequic end-to-end check"

# The responder for the certificates of the peers, and the one for the
# intermediate certificate. The certificates name them.
LEAF_RESPONDER = "ocsp-responder"
CA_RESPONDER = "ocsp-root"
RESPONDER_PORT = 8080

START_WAIT = 30
SCENARIO_TIMEOUT = 90
# How long a slow responder answers nothing, in seconds.
PAUSE = 3
# How long a client waits for a responder that never answers, in seconds.
SHORT_DEADLINE = 2


def url(host: str) -> str:
    return f"http://{host}:{RESPONDER_PORT}/"


# ------------------------------------------------------------------ matrix


@dataclasses.dataclass(frozen=True)
class Arch:
    name: str
    platform: str
    runner: str
    rust_target: str
    rustflags: tuple[str, ...] = ()


ARCHES: dict[str, Arch] = {
    a.name: a
    for a in (
        # x86-64-v3 is the lowest level that browntls builds for.
        Arch("amd64", "linux/amd64", "ubuntu-26.04", "x86_64-unknown-linux-musl",
             ("-C", "target-cpu=x86-64-v3")),
        Arch("arm64", "linux/arm64", "ubuntu-26.04-arm", "aarch64-unknown-linux-musl"),
        Arch("riscv64", "linux/riscv64", "ubuntu-24.04-riscv", "riscv64gc-unknown-linux-musl"),
    )
}


@dataclasses.dataclass(frozen=True)
class Suite:
    """An OCSP responder, whose image is `peer/NAME.Dockerfile`."""

    name: str
    description: str
    version: str  # a shell command that prints the version
    # Architectures whose runner cannot run the image.
    skip_arches: frozenset[str] = frozenset()

    @property
    def image(self) -> str:
        return f"bluequic-e2e-peer:{self.name}"


SUITES: dict[str, Suite] = {
    s.name: s
    for s in (
        # Ubuntu 26.04 for riscv64 needs the RVA23 profile, which the runner
        # does not have.
        Suite("openssl", "OpenSSL 3.5 (Ubuntu 26.04)", "openssl version",
              skip_arches=frozenset({"riscv64"})),
        Suite("openssl-3.0", "OpenSSL 3.0 (Ubuntu 24.04)", "openssl version"),
        Suite("cfssl", "cfssl 1.7 (responses signed in advance)", f"cat {SHARE}/version"),
    )
}


def image_tag(arch: Arch) -> str:
    return f"bluequic-e2e:{arch.name}"


def matrix(kind: str) -> dict[str, list[dict[str, str]]]:
    if kind == "images":
        return {"include": [{"arch": a.name, "rust_target": a.rust_target}
                            for a in ARCHES.values()]}
    return {
        "include": [
            {"arch": a.name, "runner": a.runner, "suite": s.name, "description": s.description}
            for a in ARCHES.values()
            for s in SUITES.values()
            if a.name not in s.skip_arches
        ]
    }


# --------------------------------------------------------------- scenarios


@dataclasses.dataclass(frozen=True)
class Refusal:
    """How the verifying side ends the connection."""

    reason: str  # the browntls error
    alert: int  # the TLS alert that the other side gets


REVOKED = Refusal("InvalidCertificate(Revoked)", 44)
UNKNOWN = Refusal("InvalidCertificate(UnknownRevocationStatus)", 48)
INVALID = Refusal("InvalidCertificate(InvalidOcspResponse)", 113)


@dataclasses.dataclass(frozen=True)
class Scenario:
    name: str
    # The certificate whose status matters. The server's, unless `client_auth`.
    cert: str = "good"
    # The server asks for the status of the client's certificate.
    client_auth: bool = False
    # What the verifying side does without a status: "strict" or "best-effort".
    policy: str = "strict"
    # Further options of the verifying side.
    options: tuple[str, ...] = ()
    # The responders that it may ask.
    allowed: tuple[str, ...] = (LEAF_RESPONDER,)
    # The server gets the status itself and staples it.
    staple: bool = False
    # Whose key signs the responses.
    signer: str = "inter"
    # "up"; "slow": answers after PAUSE; "silent": takes connections and never
    # answers; "down": takes no connections.
    responder: str = "up"
    # The status of the intermediate certificate: "good", "revoked", or None
    # for no responder.
    root: str | None = None
    connections: int = 1
    # What the verifying side reports: a status or a refusal.
    expect: str | Refusal = "Good"
    # The responders that answer, each once.
    answers: tuple[str, ...] = (LEAF_RESPONDER,)
    # The HTTP method of the requests.
    method: str = "GET"

    @property
    def verifier(self) -> str:
        return "server" if self.client_auth else "client"


SCENARIOS: tuple[Scenario, ...] = (
    Scenario("good"),
    Scenario("good-post", options=("--post",), method="POST"),
    Scenario("good-sha1-cert-id", options=("--sha1-cert-id",)),
    Scenario("good-delegated-signer", signer="delegate"),
    Scenario("good-cached", connections=3),
    Scenario("good-slow-responder", responder="slow", options=("--deadline", "30")),
    Scenario("revoked", cert="revoked", expect=REVOKED),
    # Best effort is about a missing status only.
    Scenario("revoked-best-effort", cert="revoked", policy="best-effort", expect=REVOKED),
    Scenario("unknown", cert="unknown", expect=UNKNOWN),
    Scenario("unknown-best-effort", cert="unknown", policy="best-effort", expect="Indeterminate"),
    Scenario("untrusted-signer", signer="stranger", expect=INVALID),
    Scenario("untrusted-signer-best-effort", signer="stranger", policy="best-effort",
             expect=INVALID),
    Scenario("chain-good", options=("--full-chain",), root="good",
             allowed=(LEAF_RESPONDER, CA_RESPONDER), answers=(LEAF_RESPONDER, CA_RESPONDER)),
    Scenario("chain-revoked-intermediate", options=("--full-chain",), root="revoked",
             allowed=(LEAF_RESPONDER, CA_RESPONDER), answers=(LEAF_RESPONDER, CA_RESPONDER),
             expect=REVOKED),
    Scenario("responder-down", responder="down", expect=UNKNOWN, answers=()),
    Scenario("responder-down-best-effort", responder="down", policy="best-effort",
             expect="Indeterminate", answers=()),
    Scenario("responder-silent", responder="silent", options=("--deadline", str(SHORT_DEADLINE)),
             expect=UNKNOWN, answers=()),
    # The certificate names a responder that the application did not allow.
    Scenario("responder-not-allowed", allowed=("elsewhere",), expect=UNKNOWN, answers=()),
    Scenario("client-certificate-good", client_auth=True, cert="client-good"),
    Scenario("client-certificate-revoked", client_auth=True, cert="client-revoked",
             expect=REVOKED),
    # The client asks nobody: the server's staple is all it has.
    Scenario("stapled", staple=True, allowed=()),
)


def verifier_args(sc: Scenario) -> list[str]:
    args = ["--ca", "/pki/root.pem", "--revocation", sc.policy, *sc.options]
    for host in sc.allowed:
        args += ["--responder", url(host)]
    return args


def server_args(sc: Scenario) -> list[str]:
    cert = "good" if sc.client_auth else sc.cert
    args = ["server", "--listen", f"0.0.0.0:{PORT}", "--connections", str(sc.connections)]
    args += ["--cert", f"/pki/{cert}.chain", "--key", f"/pki/{cert}.key"]
    if sc.client_auth:
        args += verifier_args(sc)
    if sc.staple:
        args += ["--staple", "/pki/root.pem", "--responder", url(LEAF_RESPONDER)]
    return args


def client_args(sc: Scenario) -> list[str]:
    args = ["client", "--connect", f"{SERVER}:{PORT}", "--name", SERVER]
    args += ["--connections", str(sc.connections), "--message", MESSAGE]
    if sc.client_auth:
        return [*args, "--ca", "/pki/root.pem", "--cert", f"/pki/{sc.cert}.chain",
                "--key", f"/pki/{sc.cert}.key"]
    return args + verifier_args(sc)


# ------------------------------------------------------------------ checks


@dataclasses.dataclass
class Output:
    """What one side of a connection printed."""

    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""

    def events(self, name: str) -> list[dict]:
        found = []
        for line in self.stdout.splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict) and event.get("event") == name:
                found.append(event)
        return found


def check(sc: Scenario, client: Output, server: Output) -> list[str]:
    """What is wrong with the outcome of a scenario."""
    sides = {"client": client, "server": server}
    problems = []
    for role, side in sides.items():
        problems += [f"{role}: {e.get('message')}" for e in side.events("error")]
        want = 1 if isinstance(sc.expect, Refusal) else 0
        if side.exit_code != want:
            problems.append(f"{role}: exit status {side.exit_code}, expected {want}")
    if isinstance(sc.expect, Refusal):
        problems += check_refusal(sc, sc.expect, sides)
    else:
        problems += check_connections(sc, sc.expect, sides)
    asking = server if sc.staple else sides[sc.verifier]
    problems += check_requests(sc, asking)
    for role, side in sides.items():
        if side is not asking and side.events("ocsp"):
            problems.append(f"{role}: asked a responder")
    return problems


def check_refusal(sc: Scenario, refusal: Refusal, sides: dict[str, Output]) -> list[str]:
    problems = []
    for role, side in sides.items():
        if side.events("connection"):
            problems.append(f"{role}: the connection worked")
        want: dict[str, object] = {"alert": refusal.alert}
        if role == sc.verifier:
            want |= {"by": role, "reason": refusal.reason}
        else:
            want["by"] = "peer"
        failed = side.events("failed")
        if len(failed) != 1:
            problems.append(f"{role}: {len(failed)} failures, expected 1")
        for event in failed:
            problems += differences(role, event, want)
            waited = event.get("after_ms", 0)
            if sc.responder == "silent" and role == sc.verifier and waited < SHORT_DEADLINE * 1000:
                problems.append(f"{role}: refused after {waited} ms, before the deadline")
    return problems


def check_connections(sc: Scenario, status: str, sides: dict[str, Output]) -> list[str]:
    problems = []
    for role, side in sides.items():
        problems += [f"{role}: {e.get('message')}" for e in side.events("failed")]
        connections = side.events("connection")
        if len(connections) != sc.connections:
            problems.append(f"{role}: {len(connections)} connections, expected {sc.connections}")
        for event in connections:
            want: dict[str, object] = {
                "role": role,
                "received": MESSAGE[::-1] if role == "client" else MESSAGE,
                # Only the side that checked has a status to report.
                "revocation": status if role == sc.verifier else None,
            }
            problems += differences(role, event, want)
            took = event.get("handshake_ms", 0)
            if sc.responder == "slow" and role == sc.verifier and took < (PAUSE - 1) * 1000:
                problems.append(f"{role}: connected after {took} ms, before the responder answered")
    return problems


def check_requests(sc: Scenario, side: Output) -> list[str]:
    problems = []
    requests = side.events("ocsp")
    answers = Counter((e.get("method"), e.get("url"), e.get("status")) for e in requests)
    want = Counter((sc.method, url(host), 200) for host in sc.answers)
    if answers != want:
        problems.append(f"HTTP answers {dict(answers)}, expected {dict(want)}")
    denied = len(side.events("ocsp-denied"))
    if denied != ("elsewhere" in sc.allowed):
        problems.append(f"{denied} lookups denied")
    if sc.staple and [e.get("installed") for e in side.events("staple")] != [1]:
        problems.append("the server has no staple")
    return problems


def differences(role: str, event: dict, want: dict[str, object]) -> list[str]:
    return [
        f"{role}: {key} is {event.get(key)!r}, expected {value!r}"
        for key, value in want.items()
        if event.get(key) != value
    ]


# ------------------------------------------------------------------ docker


class DockerError(RuntimeError):
    pass


def docker(
    *args: str, timeout: float = 120, check: bool = True
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            ["docker", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            # A build's steps with their durations, for the error below.
            env={**os.environ, "BUILDKIT_PROGRESS": "plain"},
        )
    except subprocess.TimeoutExpired as err:
        raise DockerError(f"docker {args[0]} took longer than {timeout} s") from err
    if check and proc.returncode != 0:
        raise DockerError(f"docker {shlex.join(args)} failed:\n{proc.stderr.strip()[-8000:]}")
    return proc


class Run:
    """The containers, the network and the certificates of one run."""

    def __init__(self, arch: Arch, suite: Suite, image: str) -> None:
        self.arch = arch
        self.suite = suite
        self.image = image
        self.id = f"bluequic-e2e-{os.getpid()}-{secrets.token_hex(4)}"
        self.pki = f"{self.id}-pki"
        self.label = ("--label", f"{LABEL}={self.id}")

    def __enter__(self) -> Run:
        try:
            docker("network", "create", *self.label, self.id)
            docker("volume", "create", *self.label, self.pki)
            docker("run", "--rm", *self.label, "-v", f"{self.pki}:/pki", self.suite.image,
                   "sh", f"{SHARE}/gen-pki.sh", "/pki", SERVER, url(LEAF_RESPONDER),
                   url(CA_RESPONDER))
        except BaseException:
            self.cleanup()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        self.remove_containers()
        docker("network", "rm", self.id, check=False)
        docker("volume", "rm", "-f", self.pki, check=False)

    def containers(self) -> list[str]:
        """The names of the run's containers, without its prefix."""
        names = docker("ps", "-a", "--filter", f"label={LABEL}={self.id}",
                       "--format", "{{.Names}}", check=False).stdout.split()
        return [name.removeprefix(f"{self.id}-") for name in names]

    def remove_containers(self) -> None:
        names = [f"{self.id}-{name}" for name in self.containers()]
        if names:
            docker("rm", "-f", *names, check=False)

    def start(self, host: str, image: str, *command: str) -> None:
        docker("run", "-d", "--name", f"{self.id}-{host}", *self.label, "--network", self.id,
               "--network-alias", host, "-v", f"{self.pki}:/pki:ro", image, *command)

    def start_bluequic(self, host: str, args: Sequence[str]) -> None:
        self.start(host, self.image, *args)

    def start_responder(self, host: str, issuer: str, known: str, signer: str) -> None:
        self.start(host, self.suite.image, "sh", f"{SHARE}/responder.sh", issuer, known, signer,
                   str(RESPONDER_PORT))
        # A connection only to see whether it listens would keep OpenSSL's
        # responder, which serves one at a time.
        listening = f"grep -Eq ':{RESPONDER_PORT:04X} 0+:0000 0A ' /proc/net/tcp /proc/net/tcp6"
        self.wait_until(
            host, lambda: docker("exec", f"{self.id}-{host}", "sh", "-c", listening,
                                 check=False).returncode == 0)

    def wait_until(self, host: str, ready) -> None:
        deadline = time.monotonic() + START_WAIT
        while not ready():
            running = docker("inspect", "-f", "{{.State.Running}}", f"{self.id}-{host}")
            if running.stdout.strip() != "true" or time.monotonic() > deadline:
                out = self.output(host)
                raise DockerError(f"{host} did not start:\n{out.stdout}{out.stderr}")
            time.sleep(0.1)

    def output(self, host: str) -> Output:
        logs = docker("logs", f"{self.id}-{host}", check=False)
        return Output(None, logs.stdout, logs.stderr)

    def finish(self, host: str, timeout: float = SCENARIO_TIMEOUT) -> Output:
        """Waits for a container to end."""
        try:
            code = int(docker("wait", f"{self.id}-{host}", timeout=timeout).stdout)
        except DockerError:
            code = None
        output = self.output(host)
        output.exit_code = code
        return output


@dataclasses.dataclass
class Result:
    scenario: str
    seconds: float
    outcome: str
    problems: list[str]


def outcome(sc: Scenario, client: Output, server: Output) -> str:
    side = server if sc.client_auth else client
    parts = [f"{e.get('reason', e.get('message'))}, alert {e.get('alert')}"
             for e in side.events("failed")]
    parts += [f"{e.get('revocation')} in {e.get('handshake_ms')} ms"
              for e in side.events("connection")]
    return "; ".join(parts) or "-"


def run_scenario(run: Run, sc: Scenario, artifacts: Path | None) -> Result:
    start = time.monotonic()
    client, server, problems = Output(), Output(), []
    try:
        if sc.responder == "down":
            # The name exists, and nothing listens.
            run.start(LEAF_RESPONDER, run.suite.image, "sleep", "infinity")
        else:
            run.start_responder(LEAF_RESPONDER, "inter", "inter.good", sc.signer)
        if sc.root is not None:
            run.start_responder(CA_RESPONDER, "root", f"root.{sc.root}", "root")
        run.start_bluequic(SERVER, server_args(sc))
        run.wait_until(SERVER, lambda: run.output(SERVER).events("listening"))
        if sc.responder in ("slow", "silent"):
            docker("pause", f"{run.id}-{LEAF_RESPONDER}")
        run.start_bluequic("quic-client", client_args(sc))
        if sc.responder == "slow":
            time.sleep(PAUSE)
            docker("unpause", f"{run.id}-{LEAF_RESPONDER}")
        client = run.finish("quic-client")
        server = run.finish(SERVER, timeout=20)
        problems = check(sc, client, server)
    except DockerError as err:
        problems.append(str(err))
    if artifacts is not None:
        directory = artifacts / sc.name
        directory.mkdir(parents=True, exist_ok=True)
        for host in run.containers():
            out = run.output(host)
            (directory / f"{host}.stdout").write_text(out.stdout)
            (directory / f"{host}.stderr").write_text(out.stderr)
        (directory / "problems.txt").write_text("".join(f"{p}\n" for p in problems))
    run.remove_containers()
    return Result(sc.name, time.monotonic() - start, outcome(sc, client, server), problems)


# ---------------------------------------------------------------- commands


def write_summary(arch: Arch, suite: Suite, version: str, results: list[Result]) -> str:
    passed = sum(not r.problems for r in results)
    lines = [
        f"### bluequic E2E: {arch.name}, {suite.description}",
        "",
        f"{passed}/{len(results)} passed. Responder: `{version or 'unknown'}`",
        "",
        "| Scenario | Result | Outcome on the verifying side | Time |",
        "| --- | --- | --- | --- |",
    ]
    for r in results:
        verdict = "**FAIL**: " + "; ".join(r.problems) if r.problems else "pass"
        cells = [r.scenario, verdict, r.outcome, f"{r.seconds:.1f} s"]
        lines.append("| " + " | ".join(
            " ".join(cell.split()).replace("|", "\\|") for cell in cells) + " |")
    return "\n".join(lines) + "\n"


def cmd_matrix(args: argparse.Namespace) -> int:
    print(json.dumps(matrix(args.kind), separators=(",", ":")))
    return 0


def cmd_list(_: argparse.Namespace) -> int:
    for sc in SCENARIOS:
        print(sc.name)
    return 0


def save_image(tag: str, path: str | None) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        docker("save", "-o", path, tag, timeout=600)


def cmd_build(args: argparse.Namespace) -> int:
    arch = ARCHES[args.arch]
    target = arch.rust_target
    triple = target.upper().replace("-", "_")
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target")) / "e2e"
    env = {
        **os.environ,
        "CARGO_TARGET_DIR": str(target_dir),
        # Static musl binaries linked by rust-lld need no C cross toolchain.
        f"CARGO_TARGET_{triple}_LINKER": "rust-lld",
        f"CARGO_TARGET_{triple}_RUSTFLAGS": " ".join(
            ("-C", "target-feature=+crt-static", *arch.rustflags)),
    }
    cargo = ["cargo", "build", "--release", "--locked", "-p", "bluequic-e2e", "--target", target]
    print("+", shlex.join(cargo), flush=True)
    subprocess.run(cargo, cwd=REPO_ROOT, env=env, check=True)
    tag = image_tag(arch)
    with tempfile.TemporaryDirectory(prefix="bluequic-e2e-image-") as context:
        shutil.copy2(target_dir / target / "release" / "bluequic-e2e", context)
        shutil.copy2(E2E_DIR / "Dockerfile", context)
        docker("build", "--platform", arch.platform, "-t", tag, context, timeout=600)
    save_image(tag, args.save)
    print(f"built {tag}")
    return 0


def build_peer(suite: Suite) -> None:
    peer = E2E_DIR / "peer"
    docker("build", "--pull", "-t", suite.image, "-f", str(peer / f"{suite.name}.Dockerfile"),
           str(peer), timeout=1800)
    print(f"built {suite.image}", flush=True)


def cmd_build_peer(args: argparse.Namespace) -> int:
    suite = SUITES[args.suite]
    build_peer(suite)
    save_image(suite.image, args.save)
    return 0


def select(names: Iterable[str]) -> list[Scenario]:
    by_name = {sc.name: sc for sc in SCENARIOS}
    names = list(names) or list(by_name)
    unknown = [name for name in names if name not in by_name]
    if unknown:
        raise SystemExit(f"unknown scenarios: {', '.join(unknown)}")
    return [by_name[name] for name in names]


def cmd_run(args: argparse.Namespace) -> int:
    arch, suite = ARCHES[args.arch], SUITES[args.suite]
    chosen = select(args.scenario)
    if not args.skip_peer_build:
        build_peer(suite)
    version = docker("run", "--rm", suite.image, "sh", "-c", suite.version).stdout.strip()
    print(f"{image_tag(arch)} with the responder of {suite.description}: {version}")
    artifacts = Path(args.artifact_dir) if args.artifact_dir else None
    results = []
    with Run(arch, suite, image_tag(arch)) as run:
        for sc in chosen:
            result = run_scenario(run, sc, artifacts)
            results.append(result)
            print(f"{'FAIL' if result.problems else 'ok  '} {sc.name} "
                  f"({result.seconds:.1f} s): {result.outcome}", flush=True)
            for problem in result.problems:
                print(f"     {problem}", flush=True)
    summary = write_summary(arch, suite, version, results)
    if artifacts is not None:
        artifacts.mkdir(parents=True, exist_ok=True)
        (artifacts / "summary.md").write_text(summary)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as file:
            file.write(summary)
    failed = sum(bool(r.problems) for r in results)
    print(f"{len(results) - failed}/{len(results)} passed")
    return 1 if failed else 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    m = sub.add_parser("matrix", help="print a matrix for GitHub Actions")
    m.add_argument("kind", choices=("images", "e2e"))
    m.set_defaults(func=cmd_matrix)

    ls = sub.add_parser("list", help="list the scenarios")
    ls.set_defaults(func=cmd_list)

    b = sub.add_parser("build", help="build the bluequic image")
    b.add_argument("--arch", required=True, choices=ARCHES)
    b.add_argument("--save", metavar="TAR", help="also write the image to TAR")
    b.set_defaults(func=cmd_build)

    bp = sub.add_parser("build-peer", help="build the image of a suite's responder")
    bp.add_argument("--suite", required=True, choices=SUITES)
    bp.add_argument("--save", metavar="TAR", help="also write the image to TAR")
    bp.set_defaults(func=cmd_build_peer)

    r = sub.add_parser("run", help="run the scenarios")
    r.add_argument("--arch", required=True, choices=ARCHES)
    r.add_argument("--suite", required=True, choices=SUITES)
    r.add_argument("--scenario", action="append", default=[], help="run only this one")
    r.add_argument("--artifact-dir", help="write logs and summary.md here")
    r.add_argument("--skip-peer-build", action="store_true",
                   help="use the responder's image that is there")
    r.set_defaults(func=cmd_run)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (DockerError, subprocess.CalledProcessError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
