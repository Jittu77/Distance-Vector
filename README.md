# Distance-Vector Router

This project implements a simplified RIP-like distance-vector router in Python and runs it inside Docker containers. Each router exchanges DV-JSON updates over UDP port `5000`, discovers directly connected subnets, installs learned routes with `ip route`, and uses Split Horizon plus stale-neighbor timeouts to handle failures.

## Files

- `router.py`: the routing daemon required by the assignment
- `Dockerfile`: image build for the router container
- `docker-compose.yml`: triangle topology with routers A, B, and C
- `report.md`: design, testing, and loop-prevention notes

## How To Run

```bash
docker compose up --build -d
```

Watch the logs:

```bash
docker compose logs -f router_a router_b router_c
```

Inspect routing state:

```bash
./scripts/show_status.sh
```

Stop one router to simulate a failure:

```bash
docker compose stop router_c
./scripts/test_failover.sh
```

Clean up:

```bash
docker compose down -v
```

## Router Behavior

- Directly connected subnets are discovered from container interfaces
- Updates are sent periodically and again immediately after route changes
- A learned route uses `neighbor_distance + 1`
- Direct routes always have distance `0`
- Split Horizon prevents sending a route back to the neighbor that is currently used as its next hop
- If a neighbor stops sending updates for `ROUTE_TIMEOUT`, its routes are removed and the table is recomputed

## Notes

- The Docker services are marked `privileged: true` so the router can modify the Linux routing table inside the container
- The implementation also rescans interfaces periodically, which allows it to work with the assignment's manual `docker network connect` style workflow
