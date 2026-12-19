#!/usr/bin/env python3
"""PreToolUse hook for Claude Code's Bash tool: deny container commands that use --privileged.

Why: a privileged container gets almost all of the host's capabilities and device access. If it
also runs an init system such as systemd as PID 1, that init can take over the host's terminals
and cgroups and bring down the desktop session of a workstation, which in the worst case ends in
a hard reset. An agent that decides to "just try it in a systemd container" can cause exactly
that, so this hook refuses the command before it runs.

What it blocks: a Bash command in which one command segment (the command split on ; & | and
newlines) names docker or podman, a run / create / exec subcommand, and a --privileged flag.
Both --privileged and --privileged=true / --privileged=1 are blocked; --privileged=false is
allowed. The check is a text match on each segment, so it also sees the command inside
`bash -c "..."`, `sudo`, `docker container run` and similar wrappers.

What it does not cover:
  * a --privileged that is hidden in a script or compose file (for example "privileged: true")
    which the command only calls, and any value that is only known at run time (a variable);
  * other runtimes and front ends (nerdctl, systemd-nspawn, the hyphenated docker-compose, ...);
  * other flags that grant broad access (--cap-add, --pid=host, --security-opt, ...);
  * anything outside the agent's Bash tool.

Override: the user runs the command themselves, outside the agent, in a separate terminal.

Contract: the tool call arrives as JSON on stdin ({"tool_name": ..., "tool_input": {"command":
...}}). To allow, the hook prints nothing and exits 0. To deny, it prints one JSON object with
hookSpecificOutput.permissionDecision = "deny" and a reason, and exits 0. Input that is not
valid JSON, or a tool other than Bash, is allowed (the hook fails open).
"""
import json
import re
import sys

SEGMENT_SPLIT = re.compile(r"[;&|\n]+")
RUNTIME = re.compile(r"(?<![\w.-])(docker|podman)(?![\w.-])")
SUBCOMMAND = re.compile(r"(?<![\w.-])(run|create|exec)(?![\w.-])")
PRIVILEGED = re.compile(r"(?<![\w-])--privileged(?:=(?:true|1))?(?![\w=-])")

REASON = (
    "Blocked by privileged-container-guard: container commands with --privileged are not allowed "
    "from the agent. A privileged container, especially one that runs an init system such as "
    "systemd as PID 1, can take over the host's terminals and kill the desktop session. Run the "
    "container without --privileged, or use a virtual machine for anything that needs a real init "
    "system. If the user really wants it, they can run the command themselves, outside the agent, "
    "in a separate terminal."
)


def is_privileged_container_command(command):
    for segment in SEGMENT_SPLIT.split(command):
        if RUNTIME.search(segment) and SUBCOMMAND.search(segment) and PRIVILEGED.search(segment):
            return True
    return False


def main():
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    if payload.get("tool_name") != "Bash":
        return 0
    command = (payload.get("tool_input") or {}).get("command") or ""
    if is_privileged_container_command(command):
        json.dump({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": REASON,
        }}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
