"""Docker containers in trouble (checks/containers)."""
import os
import subprocess
from pathlib import Path

from support import SHARED, base, mk

from servershed.core.checks import evaluate
from servershed.core.collect import parse


def test_container_in_trouble_one_finding_each():
    r = mk(base() +
           "container=app-web-1 example/web:1 Up 5 minutes (healthy)\n"
           "container=app-api-1 example/api:2 Up 5 minutes (unhealthy)\n"
           "container=app-worker-1 example/worker:2 Restarting (1) 5 seconds ago\n"
           "container=app-cron-1 example/cron:2 Exited (137) 2 hours ago\n"
           "container_restart=app-cron-1 always\n"
           "container=app-new-1 example/new:1 Created\n"
           "container=app-db-1 postgres:16 Up 3 seconds (health: starting)\n")
    found = {f.title: f for f in evaluate(SHARED, r)}       # any kind: the containers are ours
    assert set(found) == {"container app-api-1 unhealthy", "container app-worker-1 restarting",
                          "container app-cron-1 stopped", "container app-new-1 never started"}
    assert all(f.severity == "warn" for f in found.values())
    assert found["container app-api-1 unhealthy"].cmd.startswith("docker inspect --format ")
    assert found["container app-worker-1 restarting"].cmd == "docker logs --tail 50 app-worker-1"
    assert (found["container app-cron-1 stopped"].reason ==
            "Exited (137) 2 hours ago; set to restart: always")


def test_probe_lists_stopped_containers_only_when_they_should_run(tmp_path):
    docker = tmp_path / "docker"
    docker.write_text("""#!/bin/sh
case "$*" in
  "ps -aq "*) echo 1; echo 2 ;;
  "inspect "*) cat <<'X' ;;
/web always 1
/kept unless-stopped 0
/crashed on-failure 2
/finished on-failure 0
/oneoff no 1
/old  127
X
  "ps -a "*) cat <<'X' ;;
web example/web:1 Exited (1) 2 hours ago
kept example/kept:1 Exited (0) 3 days ago
crashed example/job:1 Exited (2) 4 days ago
finished example/job:1 Exited (0) 4 days ago
oneoff example/tool:1 Exited (1) 5 weeks ago
old example/tool:1 Exited (127) 11 months ago
X
  *Status*) echo "db postgres:16 Up 3 hours (healthy)" ;;
esac
""")
    docker.chmod(0o755)
    checks = Path(__file__).parents[2] / "src/servershed/core/checks"
    out = subprocess.run(
        ["sh", "-s"], capture_output=True, text=True,
        input=(checks / "probe_head.sh").read_text() + (checks / "containers/probe.sh").read_text(),
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}).stdout
    facts = parse(out)
    assert [c.split()[0] for c in facts["container"]] == ["db", "web", "kept", "crashed"]
    assert facts["container_restart"] == ["web always", "kept unless-stopped", "crashed on-failure"]
