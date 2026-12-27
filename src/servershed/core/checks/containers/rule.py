"""Docker containers in trouble."""
from __future__ import annotations

import shlex

from .. import Context, Finding, rule


BAD_CONTAINER_STATES = ("unhealthy", "restarting", "exited", "dead", "created")


def container_trouble(line: str) -> str | None:
    """A docker ps line "<name> <image> <status...>" -> the state that needs attention
    (one of BAD_CONTAINER_STATES), or None."""
    status = (line.split(" ", 2) + ["", ""])[2].lower()
    return next((w for w in BAD_CONTAINER_STATES if w in status), None)


@rule("container")
def containers(ctx: Context) -> list[Finding]:
    """One warning per container that is unhealthy, restarting, stopped or dead. The
    command shows why: the health check log for an unhealthy one, the logs otherwise.
    Stopped ones are only listed by the probe when their restart policy says they should
    run. docker runs without sudo here (the probe only sees containers when our user may)."""
    policies = dict(p.split(" ", 1) for p in ctx.all("container_restart") if " " in p)
    out = []
    for line in ctx.all("container"):
        state = container_trouble(line)
        if not state:
            continue
        name, _, rest = line.partition(" ")
        status = rest.partition(" ")[2]
        q = shlex.quote(name)
        if state == "unhealthy":
            cmd = ("docker inspect --format "
                   "'{{range .State.Health.Log}}{{.End}} {{.ExitCode}} {{.Output}}{{end}}' " + q)
            action = "see which health check fails and why"
        else:
            cmd = f"docker logs --tail 50 {q}"
            action = {"restarting": "see why it keeps crashing",
                      "exited": "see why it stopped, then start it again or remove it",
                      "created": "it never started: see why, then start it or remove it",
                      "dead": "see why it died, then remove and recreate it"}[state]
        if name in policies:
            status += f"; set to restart: {policies[name]}"
        word = {"exited": "stopped", "created": "never started"}.get(state, state)
        out.append(Finding("container", "warn", f"container {name} {word}", status, cmd, action))
    return out
