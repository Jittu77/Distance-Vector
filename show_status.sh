#!/usr/bin/env bash
set -euo pipefail

services=(router_a router_b router_c)

for service in "${services[@]}"; do
  echo "=== ${service}: ip route ==="
  docker compose exec "${service}" ip route
  echo
  echo "=== ${service}: recent logs ==="
  docker compose logs --tail=20 "${service}"
  echo
done
