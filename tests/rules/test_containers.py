"""Docker containers in trouble (checks/containers)."""
from support import SHARED, base, mk

from servershed.core.checks import evaluate


def test_container_in_trouble_one_finding_each():
    r = mk(base() +
           "container=app-web-1 example/web:1 Up 5 minutes (healthy)\n"
           "container=app-api-1 example/api:2 Up 5 minutes (unhealthy)\n"
           "container=app-worker-1 example/worker:2 Restarting (1) 5 seconds ago\n"
           "container=app-cron-1 example/cron:2 Exited (137) 2 hours ago\n"
           "container=app-db-1 postgres:16 Up 3 seconds (health: starting)\n")
    found = {f.title: f for f in evaluate(SHARED, r)}       # any kind: the containers are ours
    assert set(found) == {"container app-api-1 unhealthy", "container app-worker-1 restarting",
                          "container app-cron-1 exited"}
    assert all(f.severity == "warn" for f in found.values())
    assert found["container app-api-1 unhealthy"].cmd.startswith("docker inspect --format ")
    assert found["container app-worker-1 restarting"].cmd == "docker logs --tail 50 app-worker-1"
    assert found["container app-cron-1 exited"].reason == "Exited (137) 2 hours ago"
