#!/usr/bin/env python3
"""Tests for privileged_container_guard.py (run from the repo root: python3 -m pytest -q,
or python3 tests/test_privileged_container_guard.py).

Each deny case fails if the PRIVILEGED, RUNTIME or SUBCOMMAND check (or the deny output in main)
is removed; each allow case fails if the corresponding check is dropped or loosened.
"""
import json
import os
import subprocess
import sys
import unittest

HOOK = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "privileged_container_guard.py")


def run_hook(command, tool="Bash"):
    payload = json.dumps({"tool_name": tool, "tool_input": {"command": command}})
    out = subprocess.run([sys.executable, HOOK], input=payload, capture_output=True, text=True, check=True)
    return out.stdout


def denied(command, tool="Bash"):
    out = run_hook(command, tool)
    if not out.strip():
        return False
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


class Deny(unittest.TestCase):
    def test_systemd_container_command(self):  # a privileged container with systemd as PID 1
        self.assertTrue(denied("cd /tmp && docker run -d --name box --network none --privileged "
                               "--cgroupns=private --tmpfs /run ubuntu:24.04 /usr/lib/systemd/systemd"))

    def test_for_loop_variant(self):
        self.assertTrue(denied("for v in 22.04 24.04; do docker run -d --name n --privileged img "
                               "/usr/lib/systemd/systemd; done"))

    def test_podman_create(self):
        self.assertTrue(denied("podman create --privileged ubuntu"))

    def test_docker_exec(self):
        self.assertTrue(denied("docker exec --privileged -it box bash"))

    def test_explicit_true(self):
        self.assertTrue(denied("docker run --privileged=true ubuntu"))

    def test_container_run_form(self):
        self.assertTrue(denied("sudo -A docker container run --rm --privileged ubuntu true"))

    def test_deny_output_shape(self):  # the JSON decision contract the README documents
        decision = json.loads(run_hook("docker run --privileged ubuntu"))["hookSpecificOutput"]
        self.assertEqual(decision["hookEventName"], "PreToolUse")
        self.assertEqual(decision["permissionDecision"], "deny")
        self.assertTrue(decision["permissionDecisionReason"])


class Allow(unittest.TestCase):
    def test_plain_run(self):  # fails if PRIVILEGED is dropped
        self.assertFalse(denied("docker run --rm --network none ubuntu true"))

    def test_privileged_false(self):
        self.assertFalse(denied("docker run --privileged=false ubuntu true"))

    def test_no_runtime(self):  # fails if RUNTIME is dropped
        self.assertFalse(denied("npm run test -- --privileged"))

    def test_no_subcommand(self):  # fails if SUBCOMMAND is dropped
        self.assertFalse(denied("docker inspect box --format '{{.HostConfig.Privileged}}' # --privileged"))

    def test_split_segments(self):  # the three parts are in different segments
        self.assertFalse(denied("docker ps; echo run; grep -- --privileged x.txt"))

    def test_other_tool(self):
        self.assertFalse(denied("docker run --privileged ubuntu", tool="Read"))

    def test_bad_json(self):
        out = subprocess.run([sys.executable, HOOK], input="not json", capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout, "")


if __name__ == "__main__":
    unittest.main()
