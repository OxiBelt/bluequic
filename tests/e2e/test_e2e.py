"""Tests of the end-to-end harness that need no Docker."""

import json
import re
import unittest

import e2e


def by_name(name: str) -> e2e.Scenario:
    return e2e.select([name])[0]


def printed(exit_code: int, *events: dict) -> e2e.Output:
    return e2e.Output(exit_code, "".join(json.dumps(e) + "\n" for e in events))


def asked(host: str = e2e.LEAF_RESPONDER, method: str = "GET") -> dict:
    return {"event": "ocsp", "method": method, "url": e2e.url(host), "status": 200}


def connected(role: str, **more: object) -> dict:
    received = e2e.MESSAGE[::-1] if role == "client" else e2e.MESSAGE
    return {"event": "connection", "role": role, "received": received, "handshake_ms": 5, **more}


def failed(by: str, refusal: e2e.Refusal, **more: object) -> dict:
    return {"event": "failed", "by": by, "alert": refusal.alert, "after_ms": 5, **more}


class MatrixTest(unittest.TestCase):
    def test_every_architecture_has_an_image_and_a_suite(self) -> None:
        images = {job["arch"] for job in e2e.matrix("images")["include"]}
        jobs = e2e.matrix("e2e")["include"]
        self.assertEqual(images, set(e2e.ARCHES))
        self.assertEqual({job["arch"] for job in jobs}, images)
        self.assertEqual({job["suite"] for job in jobs}, set(e2e.SUITES))
        pairs = [(job["arch"], job["suite"]) for job in jobs]
        self.assertEqual(len(pairs), len(set(pairs)))
        self.assertNotIn(("riscv64", "openssl"), pairs)

    def test_every_suite_has_a_pinned_image(self) -> None:
        for suite in e2e.SUITES:
            text = (e2e.E2E_DIR / "peer" / f"{suite}.Dockerfile").read_text()
            bases = re.findall(r"^FROM (\S+)", text, re.MULTILINE)
            self.assertTrue(bases)
            for base in bases:
                self.assertRegex(base, r"@sha256:[0-9a-f]{64}$")


class ScenarioTest(unittest.TestCase):
    def test_names_are_unique(self) -> None:
        names = [sc.name for sc in e2e.SCENARIOS]
        self.assertEqual(len(names), len(set(names)))
        with self.assertRaises(SystemExit):
            e2e.select(["no-such-scenario"])

    def test_only_the_verifying_side_gets_the_policy(self) -> None:
        for sc in e2e.SCENARIOS:
            sides = {"client": e2e.client_args(sc), "server": e2e.server_args(sc)}
            checking = [role for role, args in sides.items() if "--revocation" in args]
            self.assertEqual(checking, [sc.verifier], sc.name)

    def test_a_stapling_server_asks_instead_of_the_client(self) -> None:
        sc = by_name("stapled")
        self.assertIn("--staple", e2e.server_args(sc))
        self.assertIn("--responder", e2e.server_args(sc))
        self.assertNotIn("--responder", e2e.client_args(sc))


class CheckTest(unittest.TestCase):
    def test_a_good_connection(self) -> None:
        sc = by_name("good")
        client = printed(0, asked(), connected("client", revocation="Good"))
        server = printed(0, connected("server"))
        self.assertEqual(e2e.check(sc, client, server), [])

    def test_a_connection_without_a_status_fails(self) -> None:
        sc = by_name("good")
        server = printed(0, connected("server"))
        for client in (
            printed(0, connected("client", revocation="Good")),
            printed(0, asked(), connected("client")),
            printed(0, asked(), connected("client", revocation="Indeterminate")),
            printed(0, asked(method="POST"), connected("client", revocation="Good")),
            printed(0, asked(), asked(), connected("client", revocation="Good")),
            printed(1, asked(), connected("client", revocation="Good")),
            printed(0, asked()),
        ):
            self.assertTrue(e2e.check(sc, client, server), client.stdout)

    def test_a_refusal(self) -> None:
        sc = by_name("revoked")
        reason = e2e.REVOKED.reason
        client = printed(1, asked(), failed("client", e2e.REVOKED, reason=reason))
        server = printed(1, failed("peer", e2e.REVOKED))
        self.assertEqual(e2e.check(sc, client, server), [])
        # For another reason, or not told to the server.
        other = printed(1, asked(), failed("client", e2e.UNKNOWN, reason=e2e.UNKNOWN.reason))
        self.assertTrue(e2e.check(sc, other, server))
        self.assertTrue(e2e.check(sc, client, printed(1)))
        # A connection that worked is none.
        worked = printed(0, asked(), connected("client", revocation="Good"))
        self.assertTrue(e2e.check(sc, worked, printed(0, connected("server"))))

    def test_the_server_refuses_a_client_certificate(self) -> None:
        sc = by_name("client-certificate-revoked")
        server = printed(1, asked(), failed("server", e2e.REVOKED, reason=e2e.REVOKED.reason))
        client = printed(1, failed("peer", e2e.REVOKED))
        self.assertEqual(e2e.check(sc, client, server), [])

    def test_a_slow_or_silent_responder_holds_the_handshake(self) -> None:
        slow = by_name("good-slow-responder")
        for took, passes in ((e2e.PAUSE * 1000, True), (5, False)):
            event = connected("client", revocation="Good", handshake_ms=took)
            problems = e2e.check(slow, printed(0, asked(), event), printed(0, connected("server")))
            self.assertEqual(problems == [], passes)
        silent = by_name("responder-silent")
        for waited, passes in ((e2e.SHORT_DEADLINE * 1000, True), (5, False)):
            event = failed("client", e2e.UNKNOWN, reason=e2e.UNKNOWN.reason, after_ms=waited)
            problems = e2e.check(silent, printed(1, event), printed(1, failed("peer", e2e.UNKNOWN)))
            self.assertEqual(problems == [], passes)

    def test_a_denied_lookup_has_to_show(self) -> None:
        sc = by_name("responder-not-allowed")
        refused = failed("client", e2e.UNKNOWN, reason=e2e.UNKNOWN.reason)
        server = printed(1, failed("peer", e2e.UNKNOWN))
        self.assertEqual(e2e.check(sc, printed(1, {"event": "ocsp-denied"}, refused), server), [])
        self.assertTrue(e2e.check(sc, printed(1, refused), server))

    def test_a_server_without_a_staple_fails(self) -> None:
        sc = by_name("stapled")
        client = printed(0, connected("client", revocation="Good"))
        for installed, passes in ((1, True), (0, False)):
            staple = {"event": "staple", "installed": installed}
            server = printed(0, asked(), staple, connected("server"))
            self.assertEqual(e2e.check(sc, client, server) == [], passes)


class SummaryTest(unittest.TestCase):
    def test_a_failure_stays_in_its_row(self) -> None:
        results = [e2e.Result("a", 1.0, "Good", []), e2e.Result("b", 2.0, "-", ["x|y\nz"])]
        text = e2e.write_summary(e2e.ARCHES["amd64"], e2e.SUITES["openssl"], "v", results)
        self.assertIn("1/2 passed", text)
        self.assertIn("| b | **FAIL**: x\\|y z | - | 2.0 s |", text)


if __name__ == "__main__":
    unittest.main()
