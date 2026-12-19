# privileged-container-guard

A PreToolUse hook for Claude Code's Bash tool that denies `docker` and `podman` `run`, `create` and `exec` commands carrying `--privileged`. A privileged container that runs an init system such as systemd as PID 1 can take over a workstation's terminals and bring down the desktop session, so the hook refuses the command before it runs.

It is one Python 3 file and uses only the standard library.

## Install

1. Copy `privileged_container_guard.py` to a stable place on your machine, for example `~/.claude/hooks/`.
2. Register it as a PreToolUse hook with the matcher `Bash`, in `~/.claude/settings.json` (or in a project's `.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /path/to/privileged_container_guard.py"
          }
        ]
      }
    ]
  }
}
```

Use the real path to the copied file in `command`.

### Hook contract

Before each Bash tool call, Claude Code runs the hook and passes the tool call as JSON on stdin, for example `{"tool_name": "Bash", "tool_input": {"command": "docker run ..."}}`.

- To allow, the hook prints nothing and exits 0.
- To deny, it prints one JSON object on stdout and exits 0:

  ```json
  {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}
  ```

  Claude Code then does not run the command and shows the reason to the agent.
- Input that is not valid JSON, or a tool other than Bash, is allowed. The hook fails open.

## What it blocks

The command is split into segments on `;`, `&`, `|` and newlines. A command is denied when one single segment contains all three of:

- `docker` or `podman` as a whole word (so `docker.io/...` image names do not count),
- `run`, `create` or `exec` as a whole word,
- the flag `--privileged`, written bare or as `--privileged=true` or `--privileged=1`.

Because it is a text match on the segment, it also sees through wrappers such as `sudo`, `docker container run`, `docker -H host run`, a shell `for` loop, or `bash -c "..."`.

Blocked:

```
docker run -d --privileged ubuntu /usr/lib/systemd/systemd
sudo podman create --privileged ubuntu
```

Allowed:

```
docker run --rm ubuntu true
docker run --privileged=false ubuntu true
```

## What it does not cover

This hook is a guard against an agent making an expensive mistake, not a security boundary.

- A `--privileged` hidden in a script or a compose file (`privileged: true`) that the command only calls, and any value that is only known at run time, such as `docker run $OPTS ubuntu`.
- Other spellings of the boolean. Only `--privileged`, `--privileged=true` and `--privileged=1` are matched; for example `--privileged=True` is not.
- Other runtimes and front ends, such as `nerdctl`, `systemd-nspawn` and the hyphenated `docker-compose`.
- Other flags that grant broad access to the host, such as `--cap-add`, `--pid=host` or `--security-opt`.
- Anything outside the agent's Bash tool: your own terminal, other tools, other programs on the machine.
- False positives are possible. A segment that merely mentions all three parts, such as `echo "docker run --privileged"`, is denied too.

## Override

Run the command yourself, outside the agent, in a separate terminal. To turn the guard off, remove the hook from `settings.json`.

## Tests

From the repository root:

```
python3 -m pytest -q
```

If pytest is not installed, `uv run --with pytest python -m pytest -q` works, and `python3 tests/test_privileged_container_guard.py` runs the same tests with only the standard library.

## License

MIT, see [LICENSE](LICENSE).
