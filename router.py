#!/usr/bin/env python3
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Set


PROTOCOL_VERSION = 1.0
MAX_DISTANCE = int(os.getenv("MAX_DISTANCE", "16"))
PORT = int(os.getenv("PORT", "5000"))
UPDATE_INTERVAL = float(os.getenv("UPDATE_INTERVAL", "5"))
ROUTE_TIMEOUT = float(os.getenv("ROUTE_TIMEOUT", "15"))
TABLE_LOG_INTERVAL = float(os.getenv("TABLE_LOG_INTERVAL", "10"))
INTERFACE_SCAN_INTERVAL = float(os.getenv("INTERFACE_SCAN_INTERVAL", "5"))
SOCKET_TIMEOUT = 1.0
STRICT_NEIGHBOR_CHECK = os.getenv("STRICT_NEIGHBOR_CHECK", "0").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}

MY_IP = os.getenv("MY_IP", "").strip()
ROUTER_NAME = os.getenv("ROUTER_ID", socket.gethostname())
DIRECT_SUBNETS_OVERRIDE = os.getenv("DIRECT_SUBNETS", "").strip()
CONFIGURED_NEIGHBORS = [
    neighbor.strip()
    for neighbor in os.getenv("NEIGHBORS", "").split(",")
    if neighbor.strip()
]

LOCK = threading.RLock()
SHUTDOWN_EVENT = threading.Event()
BROADCAST_EVENT = threading.Event()


@dataclass(frozen=True)
class RouteEntry:
    subnet: str
    distance: int
    next_hop: Optional[str]
    direct: bool
    learned_from: Optional[str]


@dataclass
class NeighborState:
    last_seen: float
    routes: Dict[str, int]


direct_subnets: Set[str] = set()
neighbor_state: Dict[str, NeighborState] = {}
routing_table: Dict[str, RouteEntry] = {}
installed_routes: Dict[str, str] = {}

def log(message: str) -> None:
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {ROUTER_NAME}: {message}", flush=True)

def normalize_subnet(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None
    
def normalize_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def discover_direct_interface_info() -> Dict[str, tuple[str, str]]:
    completed = subprocess.run(
        ["ip", "-o", "-4", "addr", "show", "scope", "global"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        log(f"Unable to discover interfaces: {completed.stderr.strip() or completed.stdout.strip()}")
        return {}

    interface_info: Dict[str, tuple[str, str]] = {}
    pattern = re.compile(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)")
    for line in completed.stdout.splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue

        interface_name = match.group(1).split("@", 1)[0]
        if interface_name == "lo":
            continue

        interface = ipaddress.ip_interface(match.group(2))
        subnet = str(interface.network)
        source_ip = str(interface.ip)
        interface_info[subnet] = (interface_name, source_ip)

    return interface_info

def discover_direct_subnets() -> Set[str]:
    if DIRECT_SUBNETS_OVERRIDE:
        discovered = {
            subnet
            for item in DIRECT_SUBNETS_OVERRIDE.split(",")
            if (subnet := normalize_subnet(item.strip()))
        }
        return discovered
    return set(discover_direct_interface_info())


def ip_in_any_subnet(ip_value: str, subnets: Set[str]) -> bool:
    normalized = normalize_ip(ip_value)
    if normalized is None:
        return False

    ip_obj = ipaddress.ip_address(normalized)
    for subnet in subnets:
        try:
            if ip_obj in ipaddress.ip_network(subnet, strict=False):
                return True
        except ValueError:
            continue
    return False


def current_direct_subnets_snapshot() -> Set[str]:
    if DIRECT_SUBNETS_OVERRIDE:
        with LOCK:
            return set(direct_subnets)

    live_interface_subnets = set(discover_direct_interface_info())
    if live_interface_subnets:
        return live_interface_subnets

    with LOCK:
        return set(direct_subnets)

def format_route(entry: RouteEntry) -> str:
    if entry.direct:
        return f"distance={entry.distance} direct"
    return f"distance={entry.distance} via={entry.next_hop}"

def better_candidate(
    candidate: RouteEntry,
    current: Optional[RouteEntry],
    previous: Optional[RouteEntry],
) -> bool:
    if current is None:
        return True
    if candidate.distance != current.distance:
        return candidate.distance < current.distance

    previous_hop = previous.next_hop if previous else None
    if candidate.next_hop == previous_hop and current.next_hop != previous_hop:
        return True
    if current.next_hop == previous_hop and candidate.next_hop != previous_hop:
        return False

    return (candidate.next_hop or "") < (current.next_hop or "")


def run_ip_route(arguments: list[str]) -> bool:
    completed = subprocess.run(  #ip route replace 10.0.2.0/24 via 10.0.1.2
        ["ip", "route", *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0:
        return True

    stderr = completed.stderr.strip()
    stdout = completed.stdout.strip()
    details = stderr or stdout or "unknown error"
    log(f"ip route {' '.join(arguments)} failed: {details}") 
    return False


def discover_kernel_direct_route_interfaces() -> Dict[str, str]:
    completed = subprocess.run(
        ["ip", "-o", "-4", "route", "show"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        log(f"Unable to read kernel routes: {completed.stderr.strip() or completed.stdout.strip()}")
        return {}

    direct_routes: Dict[str, str] = {}
    for line in completed.stdout.splitlines():
        parts = line.strip().split()
        if not parts:
            continue

        subnet = normalize_subnet(parts[0])
        if subnet is None:
            continue
        if "via" in parts or "dev" not in parts:
            continue

        try:
            interface_name = parts[parts.index("dev") + 1]
        except (ValueError, IndexError):
            continue

        direct_routes[subnet] = interface_name

    return direct_routes

def sync_kernel_routes_locked() -> bool:
    global installed_routes

    interface_info = discover_direct_interface_info()
    interface_subnets = set(interface_info)
    kernel_direct_routes = discover_kernel_direct_route_interfaces()

    desired_routes = {
        subnet: entry.next_hop
        for subnet, entry in routing_table.items()
        if not entry.direct and entry.next_hop and entry.distance < MAX_DISTANCE and subnet not in interface_subnets
    }
    changed = False

    for subnet, old_next_hop in list(installed_routes.items()):
        new_next_hop = desired_routes.get(subnet)
        if new_next_hop == old_next_hop:
            continue
        run_ip_route(["del", subnet, "via", old_next_hop])
        installed_routes.pop(subnet, None)
        changed = True

    for subnet, next_hop in desired_routes.items():
        if installed_routes.get(subnet) == next_hop:
            continue
        if run_ip_route(["replace", subnet, "via", next_hop]):
            installed_routes[subnet] = next_hop
            changed = True

    for subnet, (interface_name, source_ip) in interface_info.items():
        if kernel_direct_routes.get(subnet) == interface_name:
            continue
        if run_ip_route(["replace", subnet, "dev", interface_name, "src", source_ip]):
            changed = True

    return changed


def recompute_routing_table_locked() -> bool:
    global routing_table

    now = time.time()
    previous_table = routing_table
    next_table: Dict[str, RouteEntry] = {
        subnet: RouteEntry(
            subnet=subnet,
            distance=0,
            next_hop=None,
            direct=True,
            learned_from=None,
        )
        for subnet in sorted(direct_subnets)
    }

    for neighbor_ip, state in neighbor_state.items():
        if now - state.last_seen > ROUTE_TIMEOUT:
            continue

        for subnet, neighbor_distance in state.routes.items():
            if subnet in direct_subnets:
                continue
            if neighbor_distance >= MAX_DISTANCE:
                continue

            candidate = RouteEntry(
                subnet=subnet,
                distance=min(MAX_DISTANCE, neighbor_distance + 1),
                next_hop=neighbor_ip,
                direct=False,
                learned_from=neighbor_ip,
            )
            current = next_table.get(subnet)
            previous = previous_table.get(subnet)
            if better_candidate(candidate, current, previous):
                next_table[subnet] = candidate

    routing_table = next_table

    if previous_table != next_table:
        changed_subnets = sorted(set(previous_table) | set(next_table))
        for subnet in changed_subnets:
            before = previous_table.get(subnet)
            after = next_table.get(subnet)
            if before == after:
                continue
            if before is None and after is not None:
                log(f"Route added: {subnet} {format_route(after)}")
            elif before is not None and after is None:
                log(f"Route removed: {subnet}")
            elif before is not None and after is not None:
                log(
                    f"Route changed: {subnet} {format_route(before)} -> {format_route(after)}"
                )

    kernel_changed = sync_kernel_routes_locked()
    return previous_table != next_table or kernel_changed


def log_routing_table_snapshot() -> None:
    with LOCK:
        lines = []
        for subnet in sorted(routing_table):
            entry = routing_table[subnet]
            lines.append(f"  {subnet:<18} {format_route(entry)}")
    if not lines:
        log("Routing table is empty")
        return
    log("Routing table snapshot:\n" + "\n".join(lines))


def build_packet_for_neighbor(neighbor_ip: str, sender_ip: str) -> bytes:
    with LOCK:
        routes = []
        for subnet in sorted(routing_table):
            entry = routing_table[subnet]
            if not entry.direct and entry.next_hop == neighbor_ip:
                continue
            routes.append({"subnet": subnet, "distance": min(entry.distance, MAX_DISTANCE)})

    packet = {
        "router_id": sender_ip,
        "version": PROTOCOL_VERSION,
        "routes": routes,
    }
    return json.dumps(packet, separators=(",", ":")).encode("utf-8")


def send_update_to_neighbor(neighbor_ip: str) -> None:
    if not ip_in_any_subnet(neighbor_ip, current_direct_subnets_snapshot()):
        return

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp_socket.settimeout(SOCKET_TIMEOUT)
        udp_socket.connect((neighbor_ip, PORT))
        sender_ip = udp_socket.getsockname()[0] or MY_IP or "0.0.0.0"
        payload = build_packet_for_neighbor(neighbor_ip, sender_ip)
        udp_socket.send(payload)
    except OSError as exc:
        log(f"Failed to send update to {neighbor_ip}: {exc}")
    finally:
        udp_socket.close()


def broadcast_updates() -> None:
    while not SHUTDOWN_EVENT.is_set():
        BROADCAST_EVENT.wait(timeout=UPDATE_INTERVAL)
        BROADCAST_EVENT.clear()

        for neighbor_ip in CONFIGURED_NEIGHBORS:
            send_update_to_neighbor(neighbor_ip)


def parse_routes(payload_routes: object) -> Dict[str, int]:
    parsed_routes: Dict[str, int] = {}
    if not isinstance(payload_routes, list):
        return parsed_routes

    for item in payload_routes:
        if not isinstance(item, dict):
            continue
        subnet = normalize_subnet(str(item.get("subnet", "")).strip())
        if subnet is None:
            continue
        try:
            distance = int(item.get("distance"))
        except (TypeError, ValueError):
            continue
        if distance < 0:
            continue
        parsed_routes[subnet] = min(distance, MAX_DISTANCE)

    return parsed_routes


def listen_for_updates() -> None:
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_socket.bind(("0.0.0.0", PORT))
    udp_socket.settimeout(SOCKET_TIMEOUT)

    log(f"Listening for DV updates on UDP/{PORT}")

    try:
        while not SHUTDOWN_EVENT.is_set():
            try:
                packet, address = udp_socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if not SHUTDOWN_EVENT.is_set():
                    log(f"Socket receive error: {exc}")
                continue

            try:
                payload = json.loads(packet.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                log(f"Ignoring invalid packet from {address[0]}")
                continue

            if payload.get("version") != PROTOCOL_VERSION:
                log(f"Ignoring packet from {address[0]} with unsupported version")
                continue

            advertised_ip = normalize_ip(str(payload.get("router_id", "")).strip())
            sender_ip = advertised_ip or normalize_ip(address[0])
            if sender_ip is None:
                continue

            if not ip_in_any_subnet(sender_ip, current_direct_subnets_snapshot()):
                continue

            if STRICT_NEIGHBOR_CHECK and CONFIGURED_NEIGHBORS and sender_ip not in CONFIGURED_NEIGHBORS and address[0] not in CONFIGURED_NEIGHBORS:
                log(f"Ignoring update from unexpected neighbor {sender_ip}")
                continue

            routes = parse_routes(payload.get("routes"))
            log(f"Received {len(routes)} routes from {sender_ip}")

            with LOCK:
                neighbor_state[sender_ip] = NeighborState(last_seen=time.time(), routes=routes)
                changed = recompute_routing_table_locked()

            if changed:
                BROADCAST_EVENT.set()
    finally:
        udp_socket.close()


def reap_stale_neighbors() -> None:
    while not SHUTDOWN_EVENT.is_set():
        time.sleep(1)
        expired_neighbors = []
        with LOCK:
            now = time.time()
            for neighbor_ip, state in list(neighbor_state.items()):
                if now - state.last_seen <= ROUTE_TIMEOUT:
                    continue
                expired_neighbors.append(neighbor_ip)
                neighbor_state.pop(neighbor_ip, None)

            if not expired_neighbors:
                continue

            for neighbor_ip in expired_neighbors:
                log(f"Neighbor timed out: {neighbor_ip}")

            changed = recompute_routing_table_locked()

        if changed:
            BROADCAST_EVENT.set()


def refresh_direct_subnets() -> None:
    if DIRECT_SUBNETS_OVERRIDE:
        return

    while not SHUTDOWN_EVENT.is_set():
        time.sleep(INTERFACE_SCAN_INTERVAL)
        discovered = discover_direct_subnets()

        with LOCK:
            global direct_subnets
            if discovered == direct_subnets:
                continue

            removed = sorted(direct_subnets - discovered)
            added = sorted(discovered - direct_subnets)
            direct_subnets = discovered

            if added:
                log(f"Direct subnets added: {', '.join(added)}")
            if removed:
                log(f"Direct subnets removed: {', '.join(removed)}")

            changed = recompute_routing_table_locked()

        if changed:
            BROADCAST_EVENT.set()


def periodic_table_logger() -> None:
    while not SHUTDOWN_EVENT.is_set():
        time.sleep(TABLE_LOG_INTERVAL)
        log_routing_table_snapshot()


def initialize_state() -> None:
    global direct_subnets, routing_table

    direct_subnets = discover_direct_subnets()
    routing_table = {
        subnet: RouteEntry(
            subnet=subnet,
            distance=0,
            next_hop=None,
            direct=True,
            learned_from=None,
        )
        for subnet in sorted(direct_subnets)
    }

    log(f"Configured neighbors: {', '.join(CONFIGURED_NEIGHBORS) or 'none'}")
    log(f"Initial direct subnets: {', '.join(sorted(direct_subnets)) or 'none'}")
    log_routing_table_snapshot()


def main() -> None:
    initialize_state()

    workers = [
        threading.Thread(target=broadcast_updates, daemon=True),
        threading.Thread(target=reap_stale_neighbors, daemon=True),
        threading.Thread(target=periodic_table_logger, daemon=True),
        threading.Thread(target=refresh_direct_subnets, daemon=True),
    ]

    for worker in workers:
        worker.start()

    BROADCAST_EVENT.set()

    try:
        listen_for_updates()
    except KeyboardInterrupt:
        log("Shutting down")
    finally:
        SHUTDOWN_EVENT.set()


if __name__ == "__main__":
    main()
