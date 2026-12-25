#!/usr/bin/env python3
"""Select the best Mihomo proxy node prioritizing bandwidth over latency.

Requires Mihomo External Controller API plus a dedicated HTTP probe listener
bound to an isolated selector group (matching the companion setup in 1.txt.txt)
so probing only changes the test selector. Enable the local HTTP controller in
Clash Verge and set MIHOMO_SECRET. The desktop app can restore saved selections
when it restarts. This script never edits the app's profiles.

Run with --once --dry-run to measure without writing the live group or history.
This still downloads samples and temporarily switches the dedicated probe group.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

BUILTIN_POLICIES = frozenset({
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
})

INVALID_NODE_RE = re.compile(
    r"剩余流量|距离下次|套餐到期|过期时间|到期时间|重置时间|官方网址|官网|网址|"
    r"邀请|电报|群组|公告|客服|维护|失联|不可用|Traffic|Expire|Reset|Website",
    re.IGNORECASE,
)

CHUNK_SIZE = 65536
MAX_REDIRECTS = 3
FAILURE_LIMIT = 2
RETRY_SECONDS = 1800
DEFAULT_HISTORY = Path.home() / ".cache" / "clash-verge" / "bandwidth-select.json"


@dataclass(frozen=True)
class ProbeResult:
    name: str
    bandwidth_mbps: float
    delay_ms: int
    downloaded_bytes: int
    transfer_seconds: float


@dataclass
class NodeHistory:
    last_probe: float = 0
    bandwidth_mbps: float = 0
    delay_ms: int = 0
    failures: int = 0
    retry_at: float = 0

    def succeed(self, delay_ms: int, bandwidth_mbps: float | None = None) -> None:
        self.delay_ms = delay_ms
        if bandwidth_mbps is not None:
            self.bandwidth_mbps = bandwidth_mbps
        self.failures = 0
        self.retry_at = 0

    def fail(self, now: float) -> None:
        self.failures += 1
        if self.failures >= FAILURE_LIMIT:
            self.retry_at = now + RETRY_SECONDS


@dataclass
class History:
    scope: str = ""
    selected: str = ""
    hold_until: float = 0
    nodes: dict[str, NodeHistory] = field(default_factory=dict)

    def observe(self, name: str, hold_seconds: int) -> None:
        if not hold_seconds:
            self.hold_until = 0
        elif self.selected and name != self.selected:
            self.hold_until = time.time() + hold_seconds
        self.selected = name


def load_history(path: Path) -> History:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        nodes = {name: NodeHistory(**values) for name, values in data.pop("nodes").items()}
        history = History(nodes=nodes, **data)
        if not math.isfinite(history.hold_until) or any(
            not math.isfinite(value) for node in nodes.values() for value in vars(node).values()
        ):
            raise ValueError("non-finite history value")
        return history
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        print(f"Warning: ignoring unreadable history: {exc}", file=sys.stderr)
    return History()


def save_history(path: Path, history: History) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
        try:
            with tmp:
                json.dump(asdict(history), tmp, ensure_ascii=False)
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    except OSError as exc:
        print(f"Warning: history was not saved: {exc}", file=sys.stderr)


class MihomoClient:
    def __init__(self, controller_url: str, secret: str = "", timeout: float = 10.0) -> None:
        self.base_url = controller_url.rstrip("/")
        self.secret = secret
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, object] | None = None,
        timeout: float | None = None,
    ) -> object:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        # Delay workers must bypass system proxies and not share a mutable opener.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout or self.timeout) as resp:
            body = resp.read()
            if not body:
                return None
            return json.loads(body.decode("utf-8"))

    def get_proxy(self, name: str) -> dict[str, object]:
        encoded = urllib.parse.quote(name, safe="")
        data = self._request("GET", f"/proxies/{encoded}")
        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected response for proxy '{name}': {data!r}")
        return data

    def select_proxy(self, group: str, node: str) -> None:
        encoded = urllib.parse.quote(group, safe="")
        self._request("PUT", f"/proxies/{encoded}", payload={"name": node})

    def get_delay(self, node: str, test_url: str, timeout_ms: int) -> int | None:
        encoded = urllib.parse.quote(node, safe="")
        query = urllib.parse.urlencode({"url": test_url, "timeout": str(timeout_ms)})
        timeout_sec = max(timeout_ms / 1000.0 + 2.0, 5.0)
        try:
            data = self._request("GET", f"/proxies/{encoded}/delay?{query}", timeout=timeout_sec)
        except (OSError, http.client.HTTPException, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        delay = data.get("delay")
        if isinstance(delay, int) and delay > 0:
            return delay
        return None


def is_candidate_node(name: str, blocked_names: frozenset[str]) -> bool:
    return (
        bool(name.strip())
        and name not in BUILTIN_POLICIES
        and name not in blocked_names
        and not INVALID_NODE_RE.search(name)
    )


def rank_results(results: list[ProbeResult]) -> list[ProbeResult]:
    """Primary: higher bandwidth; secondary: lower delay; tie-break: name."""
    return sorted(results, key=lambda r: (-r.bandwidth_mbps, r.delay_ms, r.name))


def choose_winner(
    ranked: list[ProbeResult],
    current_name: str,
    bw_tolerance_pct: float,
    delay_tolerance_ms: int,
) -> ProbeResult:
    # A single peak-relative window avoids chaining near-ties across the whole ranking.
    threshold = ranked[0].bandwidth_mbps * (1.0 - bw_tolerance_pct / 100.0)
    contenders = [r for r in ranked if r.bandwidth_mbps >= threshold]
    best = min(contenders, key=lambda r: r.delay_ms)
    current = next((r for r in contenders if r.name == current_name), None)
    if current and best.delay_ms + delay_tolerance_ms >= current.delay_ms:
        return current
    return best


def sample_batch(
    alive: list[tuple[str, int]], current: str, nodes: dict[str, NodeHistory], limit: int
) -> list[tuple[str, int]]:
    # Reserve a slot for the current node and rotate the others, even across --once runs.
    alive.sort(key=lambda pair: (pair[0] != current, nodes[pair[0]].last_probe, pair[1], pair[0]))
    if not limit or len(alive) <= limit:
        return alive
    start = int(alive[0][0] == current)
    if limit - start >= 2:
        # Recheck a previous strong performer but always leave room for exploration.
        fastest = max(alive[start:], key=lambda pair: nodes[pair[0]].bandwidth_mbps)
        alive.remove(fastest)
        alive.insert(start, fastest)
    return alive[:limit]


def _open_proxied_response(
    target_url: str,
    proxy_host: str,
    proxy_port: int,
    connect_timeout: float,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse, str]:
    ssl_ctx = ssl.create_default_context()
    current_url = target_url

    for _ in range(MAX_REDIRECTS + 1):
        parsed = urllib.parse.urlsplit(current_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported test URL scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise ValueError(f"Test URL is missing hostname: {current_url!r}")

        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        headers = {
            "Host": parsed.netloc,
            "Connection": "close",
            "Accept-Encoding": "identity",
            "User-Agent": "clash-bandwidth-select/1.0",
        }

        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                proxy_host,
                proxy_port,
                timeout=connect_timeout,
                context=ssl_ctx,
            )
            conn.set_tunnel(parsed.hostname, port)
            request_target = path
        else:
            conn = http.client.HTTPConnection(
                proxy_host,
                proxy_port,
                timeout=connect_timeout,
            )
            request_target = current_url

        try:
            conn.request("GET", request_target, headers=headers)
            resp = conn.getresponse()
        except Exception:
            conn.close()
            raise

        if resp.status in (301, 302, 303, 307, 308):
            location = resp.getheader("Location")
            conn.close()
            if not location:
                raise RuntimeError(f"Redirect {resp.status} without Location header")
            current_url = urllib.parse.urljoin(current_url, location)
            continue

        return conn, resp, current_url

    raise RuntimeError(f"Too many redirects fetching {target_url}")


def measure_download_bandwidth(
    test_url: str,
    proxy_url: str,
    max_bytes: int,
    sample_seconds: float,
    connect_timeout: float,
    min_bytes: int,
) -> tuple[float, int, float]:
    proxy_parsed = urllib.parse.urlsplit(proxy_url)
    if not proxy_parsed.hostname or not proxy_parsed.port:
        raise ValueError(f"Invalid --probe-proxy URL: {proxy_url!r}")

    conn, resp, _ = _open_proxied_response(
        test_url,
        proxy_parsed.hostname,
        proxy_parsed.port,
        connect_timeout,
    )
    try:
        if resp.status != 200:
            raise RuntimeError(f"Unexpected HTTP status {resp.status}")

        total_bytes = 0
        # Start timing after response headers arrive so throughput reflects payload transfer.
        started = time.monotonic()
        deadline = started + sample_seconds

        while total_bytes < max_bytes:
            remaining_sec = deadline - time.monotonic()
            if remaining_sec <= 0:
                break
            if conn.sock is not None:
                conn.sock.settimeout(max(min(remaining_sec, connect_timeout), 0.1))
            to_read = min(CHUNK_SIZE, max_bytes - total_bytes)
            chunk = resp.read(to_read)
            if not chunk:
                break
            total_bytes += len(chunk)

        elapsed = max(time.monotonic() - started, 0.001)
        if total_bytes < min_bytes:
            raise RuntimeError(f"Sample too small ({total_bytes} bytes < {min_bytes} bytes)")

        mbps = (total_bytes * 8.0) / (elapsed * 1_000_000.0)
        return mbps, total_bytes, elapsed
    finally:
        resp.close()
        conn.close()


def format_bytes(num_bytes: int) -> str:
    if num_bytes >= 1_000_000:
        return f"{num_bytes / 1_000_000:.2f} MB"
    if num_bytes >= 1_000:
        return f"{num_bytes / 1_000:.1f} KB"
    return f"{num_bytes} B"


def print_table(ranked: list[ProbeResult], current_name: str, winner_name: str) -> None:
    print()
    print(f"{'Rank':>4}  {'Bandwidth':>11}  {'Delay':>8}  {'Sample':>9}  Node")
    print("-" * 72)
    for idx, item in enumerate(ranked, start=1):
        markers: list[str] = []
        if item.name == current_name:
            markers.append("current")
        if item.name == winner_name:
            markers.append("recommended")
        suffix = f"  [{', '.join(markers)}]" if markers else ""
        print(
            f"{idx:>4}  {item.bandwidth_mbps:>7.2f} Mbps  {item.delay_ms:>5} ms  "
            f"{format_bytes(item.downloaded_bytes):>9}  {item.name}{suffix}"
        )


def read_selector(client: MihomoClient, group: str) -> tuple[str, list[str]]:
    info = client.get_proxy(group)
    members = info.get("all")
    current = info.get("now")
    if info.get("type") != "Selector":
        raise ValueError(f"'{group}' must be a select group")
    if not isinstance(members, list) or not all(isinstance(name, str) for name in members):
        raise ValueError(f"'{group}' has an invalid member list")
    if not isinstance(current, str) or not current or current not in members:
        raise ValueError(f"'{group}' has no active selection or is still loading")
    return current, members


def probe_batch(
    args: argparse.Namespace,
    client: MihomoClient,
    batch: list[tuple[str, int]],
    original_probe: str,
    history: History,
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    last_probe = original_probe
    try:
        for idx, (name, delay_ms) in enumerate(batch, start=1):
            # All downloads share one selector. Never overlap them.
            client.select_proxy(args.probe_group, name)
            last_probe = name
            node = history.nodes[name]
            node.last_probe = time.time()
            try:
                mbps, downloaded, elapsed = measure_download_bandwidth(
                    test_url=args.test_url or f"https://speed.cloudflare.com/__down?bytes={args.max_bytes}",
                    proxy_url=args.probe_proxy,
                    max_bytes=args.max_bytes,
                    sample_seconds=args.sample_seconds,
                    connect_timeout=args.connect_timeout,
                    min_bytes=args.min_bytes,
                )
            except Exception as exc:
                node.fail(time.time())
                print(f"  ({idx}/{len(batch)})  failed      | {delay_ms:>5} ms | {name} ({exc})")
                if name == history.selected and node.failures < FAILURE_LIMIT:
                    break
                continue

            active, _ = read_selector(client, args.probe_group)
            if active != name:
                raise RuntimeError("probe selection changed during download")
            node.succeed(delay_ms, mbps)
            results.append(ProbeResult(name, mbps, delay_ms, downloaded, elapsed))
            print(
                f"  ({idx}/{len(batch)}) {mbps:>7.2f} Mbps | {delay_ms:>5} ms | "
                f"{format_bytes(downloaded):>8} in {elapsed:.2f}s | {name}"
            )
    finally:
        if last_probe != original_probe:
            try:
                active, members = read_selector(client, args.probe_group)
                if active == last_probe and original_probe in members:
                    client.select_proxy(args.probe_group, original_probe)
            except Exception as exc:
                print(f"Warning: could not restore the probe group: {exc}", file=sys.stderr)
    return results


def run_once(args: argparse.Namespace, history: History | None = None) -> int:
    if args.group == args.probe_group:
        print("Error: live and probe groups must be different.", file=sys.stderr)
        return 2

    client = MihomoClient(args.controller, secret=args.secret)
    try:
        current_name, raw_members = read_selector(client, args.group)
        original_probe, probe_members = read_selector(client, args.probe_group)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            print("Error: selector not found. Apply 1.txt.txt and reload the profile.", file=sys.stderr)
        elif exc.code in (401, 403):
            print("Error: controller rejected the request. Check MIHOMO_SECRET.", file=sys.stderr)
        else:
            print(f"Error: failed to query the controller: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error: check the local External Controller and selectors: {exc}", file=sys.stderr)
        return 1

    blocked = frozenset({args.group, args.probe_group, "GLOBAL"})
    shared = set(probe_members)
    candidates = sorted({
        name for name in raw_members
        if is_candidate_node(name, blocked) and name in shared
    })
    if not candidates or current_name not in shared:
        print("Error: no shared candidates or the active node is missing from the probe group.", file=sys.stderr)
        return 1

    if history is None:
        history = History()
    # Provider refreshes can add and remove nodes during a manual hold.
    identity = [args.controller, args.group, args.probe_group, args.probe_proxy]
    scope = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    if history.scope != scope:
        history.scope = scope
        history.nodes.clear()
        history.selected = ""
        history.hold_until = 0
    history.nodes = {name: history.nodes.get(name) or NodeHistory() for name in candidates}
    history.observe(current_name, args.manual_hold)
    now = time.time()
    if history.hold_until > now:
        print(f"Selection changed externally. Holding '{current_name}' for {history.hold_until - now:.0f}s.")
        return 0
    if candidates == [current_name]:
        print("No alternative node. Skipping probes.")
        return 0

    nodes = history.nodes
    ready = [name for name in candidates if name == current_name or nodes[name].retry_at <= now]
    print(f"[{time.strftime('%H:%M:%S')}] Stage 1: checking latency for {len(ready)} nodes...")

    def check_delay(name: str) -> int | None:
        return client.get_delay(name, args.delay_url, args.delay_timeout_ms)

    alive: list[tuple[str, int]] = []
    with ThreadPoolExecutor(max_workers=args.delay_workers) as pool:
        for name, delay in zip(ready, pool.map(check_delay, ready)):
            if delay is None:
                nodes[name].fail(time.time())
            else:
                alive.append((name, delay))

    if not alive:
        print("No reachable nodes responded to delay check. Leaving selection unchanged.")
        return 1
    batch = sample_batch(alive, current_name, nodes, args.max_candidates)
    if batch[0][0] == current_name:
        if len(batch) == 1:
            nodes[current_name].succeed(batch[0][1])
            print("No alternative in the batch. Skipping downloads.")
            return 0
    elif current_name in nodes and nodes[current_name].failures < FAILURE_LIMIT:
        print("First delay failure on the active node. Waiting for confirmation next round.")
        return 1

    print(
        f"[{time.strftime('%H:%M:%S')}] Stage 2: measuring {len(batch)} of {len(alive)} reachable nodes "
        f"(payload cap {format_bytes(args.max_bytes * len(batch))} total)..."
    )
    try:
        results = probe_batch(args, client, batch, original_probe, history)
    except Exception as exc:
        print(f"Error: probe selector unavailable or changed: {exc}", file=sys.stderr)
        return 1
    if not results:
        print("No usable bandwidth samples. Leaving selection unchanged.")
        return 1

    ranked = rank_results(results)
    winner = choose_winner(ranked, current_name, args.bw_tolerance_pct, args.delay_tolerance_ms)
    print_table(ranked, current_name=current_name, winner_name=winner.name)

    if args.dry_run:
        print(f"\nDry run: would select '{winner.name}' ({winner.bandwidth_mbps:.2f} Mbps, {winner.delay_ms} ms).")
        return 0

    if winner.name == current_name:
        print(f"\nKeeping current node '{winner.name}' ({winner.bandwidth_mbps:.2f} Mbps, {winner.delay_ms} ms).")
        return 0

    try:
        # A manual choice or profile reload invalidates the whole measurement round.
        latest, members = read_selector(client, args.group)
        if latest != current_name or members != raw_members:
            history.observe(latest, args.manual_hold)
            print("Selection or membership changed during probing. Skipping the switch.")
            return 0
        client.select_proxy(args.group, winner.name)
        confirmed, _ = read_selector(client, args.group)
    except Exception as exc:
        print(f"\nError: could not complete or confirm the switch: {exc}", file=sys.stderr)
        return 1
    if confirmed != winner.name:
        history.observe(confirmed, args.manual_hold)
        print("Selection did not match after switching. No retry.", file=sys.stderr)
        return 1

    history.selected = winner.name
    print(
        f"\nSwitched '{args.group}': '{current_name}' -> '{winner.name}' "
        f"({winner.bandwidth_mbps:.2f} Mbps, {winner.delay_ms} ms)."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Measure Mihomo proxy node bandwidth sequentially and select "
        "by highest bandwidth first, lowest latency second."
    )
    parser.add_argument(
        "--controller",
        default=os.environ.get("MIHOMO_CONTROLLER", "http://127.0.0.1:9097"),
        help="Mihomo External Controller URL (default: %(default)s or $MIHOMO_CONTROLLER)",
    )
    parser.add_argument(
        "--secret",
        default=os.environ.get("MIHOMO_SECRET", ""),
        help="Mihomo External Controller secret (default: $MIHOMO_SECRET)",
    )
    parser.add_argument(
        "--group",
        default="⚡ 自动高带宽",
        help="Target select proxy group to control (default: %(default)s)",
    )
    parser.add_argument(
        "--probe-group",
        default="🧪 带宽测速",
        help="Isolated select group bound to --probe-proxy (default: %(default)s)",
    )
    parser.add_argument(
        "--probe-proxy",
        default="http://127.0.0.1:17899",
        help="Local HTTP listener URL bound to --probe-group (default: %(default)s)",
    )
    parser.add_argument(
        "--delay-url",
        default="https://www.gstatic.com/generate_204",
        help="URL for Stage 1 alive/latency check (default: %(default)s)",
    )
    parser.add_argument(
        "--delay-timeout-ms",
        type=int,
        default=4000,
        help="Timeout in ms for Stage 1 delay check (default: %(default)s)",
    )
    parser.add_argument(
        "--test-url",
        help="Custom payload URL (default: Cloudflare download sized to --max-bytes)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=500_000,
        help="Max bytes downloaded per node (default: %(default)s)",
    )
    parser.add_argument(
        "--sample-seconds",
        type=float,
        default=4.0,
        help="Max seconds spent reading payload per node (default: %(default)s)",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=6.0,
        help="Socket/TLS/header timeout per node in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--min-bytes",
        type=int,
        default=65_536,
        help="Minimum downloaded bytes for a valid sample (default: %(default)s)",
    )
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=4,
        help="Sample limit including the active node, 0 tests all, 1 is failover only (default: %(default)s)",
    )
    parser.add_argument(
        "--delay-workers",
        type=int,
        default=6,
        help="Parallel latency checks, 1 to 32 (default: %(default)s)",
    )
    parser.add_argument(
        "--manual-hold",
        type=int,
        default=1800,
        help="Pause after an external selection in seconds, 0 disables the pause (default: %(default)s)",
    )
    parser.add_argument(
        "--history-file",
        type=Path,
        default=DEFAULT_HISTORY,
        help="Local node statistics for rotation and failure tracking (default: %(default)s)",
    )
    parser.add_argument(
        "--no-history",
        action="store_const",
        const=None,
        dest="history_file",
        help="Keep history in memory only",
    )
    parser.add_argument(
        "--bw-tolerance-pct",
        type=float,
        default=5.0,
        help="Prefer lower delay within this %% of peak Mbps (default: %(default)s)",
    )
    parser.add_argument(
        "--delay-tolerance-ms",
        type=int,
        default=20,
        help="Anti-flap delay tolerance in ms when bandwidth is tied (default: %(default)s)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=600,
        help="Seconds between runs when looping (default: %(default)s)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single probe round and exit",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Probe and rank without writing the target group or history file",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)
    if not 0 < args.min_bytes <= args.max_bytes:
        parser.error("require 0 < --min-bytes <= --max-bytes")
    if not 1 <= args.delay_workers <= 32:
        parser.error("--delay-workers must be between 1 and 32")
    if args.max_candidates < 0 or args.manual_hold < 0 or args.delay_tolerance_ms < 0:
        parser.error("candidate limit, hold time and delay tolerance must be nonnegative")
    if not 0 <= args.bw_tolerance_pct < 100:
        parser.error("--bw-tolerance-pct must be between 0 and 100 (exclusive upper bound)")
    if any(not math.isfinite(s) or s <= 0 for s in (args.connect_timeout, args.sample_seconds, args.delay_timeout_ms)):
        parser.error("timeouts and sample duration must be positive")
    if args.group == args.probe_group:
        parser.error("--group and --probe-group must be different")

    path = args.history_file.expanduser() if args.history_file else None
    history = load_history(path) if path else History()
    try:
        while True:
            status = run_once(args, history)
            if path and history.scope and not args.dry_run:
                save_history(path, history)
            if args.once or args.interval <= 0:
                return status
            print(f"\nSleeping {args.interval}s before next round (Ctrl+C to stop)...")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
