#!/usr/bin/env python3
"""Select the best Mihomo proxy node prioritizing bandwidth over latency.

Requires Mihomo External Controller API plus a dedicated HTTP probe listener
bound to an isolated selector group (matching the companion setup in 1.txt.txt)
so active traffic is not disturbed while measuring each node sequentially.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.client
import json
import os
import re
import ssl
import sys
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


@dataclass(frozen=True)
class ProbeResult:
    name: str
    bandwidth_mbps: float
    delay_ms: int
    downloaded_bytes: int
    transfer_seconds: float


class MihomoClient:
    def __init__(self, controller_url: str, secret: str = "", timeout: float = 10.0) -> None:
        self.base_url = controller_url.rstrip("/")
        self.secret = secret
        self.timeout = timeout
        # Always bypass system proxies when talking to the local controller API.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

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
        with self._opener.open(req, timeout=timeout or self.timeout) as resp:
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
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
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


def should_switch(
    current: ProbeResult | None,
    candidate: ProbeResult,
    bw_tolerance_pct: float,
    delay_tolerance_ms: int,
) -> bool:
    if current is None:
        return True
    factor = 1.0 + max(bw_tolerance_pct, 0.0) / 100.0
    if candidate.bandwidth_mbps > current.bandwidth_mbps * factor:
        return True
    if current.bandwidth_mbps > candidate.bandwidth_mbps * factor:
        return False
    # Bandwidth is tied within tolerance: lower latency wins.
    return candidate.delay_ms + max(delay_tolerance_ms, 0) < current.delay_ms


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
            markers.append("selected")
        suffix = f"  [{', '.join(markers)}]" if markers else ""
        print(
            f"{idx:>4}  {item.bandwidth_mbps:>7.2f} Mbps  {item.delay_ms:>5} ms  "
            f"{format_bytes(item.downloaded_bytes):>9}  {item.name}{suffix}"
        )


def run_once(args: argparse.Namespace) -> int:
    if args.group == args.probe_group:
        print(
            "Error: --group and --probe-group must be different so probing does not disrupt live traffic.",
            file=sys.stderr,
        )
        return 2

    client = MihomoClient(args.controller, secret=args.secret)

    group_info: dict[str, object] | None = None
    probe_info: dict[str, object] | None = None
    for label, name in (("target group", args.group), ("probe group", args.probe_group)):
        try:
            info = client.get_proxy(name)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                print(
                    f"Error: {label} '{name}' not found at {args.controller}.\n"
                    f"Apply the updated 1.txt.txt global extension script and reload your profile.",
                    file=sys.stderr,
                )
            else:
                print(
                    f"Error: failed to query {label} '{name}' at {args.controller}: {exc}",
                    file=sys.stderr,
                )
            return 1
        except Exception as exc:
            print(
                f"Error: failed to query Mihomo API at {args.controller}: {exc}\n"
                f"Ensure External Controller is enabled.",
                file=sys.stderr,
            )
            return 1
        if label == "target group":
            group_info = info
        else:
            probe_info = info
    assert group_info is not None and probe_info is not None

    if group_info.get("type") != "Selector":
        print(
            f"Error: target group '{args.group}' must be type 'select' (got {group_info.get('type')!r}).",
            file=sys.stderr,
        )
        return 1
    if probe_info.get("type") != "Selector":
        print(
            f"Error: probe group '{args.probe_group}' must be type 'select' (got {probe_info.get('type')!r}).",
            file=sys.stderr,
        )
        return 1

    raw_members = group_info.get("all")
    if not isinstance(raw_members, list):
        print(f"Error: target group '{args.group}' has no member list.", file=sys.stderr)
        return 1

    probe_members_raw = probe_info.get("all")
    probe_member_set = (
        frozenset(m for m in probe_members_raw if isinstance(m, str))
        if isinstance(probe_members_raw, list)
        else frozenset()
    )

    blocked = frozenset({args.group, args.probe_group, "GLOBAL"})
    candidates = [
        name
        for name in raw_members
        if isinstance(name, str) and is_candidate_node(name, blocked) and name in probe_member_set
    ]
    if not candidates:
        print(
            f"Error: no shared candidate nodes found between '{args.group}' and '{args.probe_group}'.",
            file=sys.stderr,
        )
        return 1

    current_name = group_info.get("now") if isinstance(group_info.get("now"), str) else ""
    print(f"[{time.strftime('%H:%M:%S')}] Stage 1: checking latency for {len(candidates)} nodes...")

    alive: list[tuple[str, int]] = []
    for name in candidates:
        delay = client.get_delay(name, args.delay_url, args.delay_timeout_ms)
        if delay is not None:
            alive.append((name, delay))

    if not alive:
        print("No reachable nodes responded to delay check; leaving selection unchanged.")
        return 1

    alive.sort(key=lambda pair: (pair[1], pair[0]))
    if args.max_candidates > 0 and len(alive) > args.max_candidates:
        alive = alive[: args.max_candidates]
        # Keep the active node in the sample so anti-flap comparison stays valid.
        if current_name and all(name != current_name for name, _ in alive):
            cur_delay = client.get_delay(current_name, args.delay_url, args.delay_timeout_ms)
            if cur_delay is not None and current_name in probe_member_set:
                alive.append((current_name, cur_delay))

    print(
        f"[{time.strftime('%H:%M:%S')}] Stage 2: measuring bandwidth for {len(alive)} alive nodes "
        f"(cap {format_bytes(args.max_bytes)}, max {args.sample_seconds:.1f}s each)..."
    )

    results: list[ProbeResult] = []
    for idx, (name, delay_ms) in enumerate(alive, start=1):
        try:
            client.select_proxy(args.probe_group, name)
            mbps, downloaded, elapsed = measure_download_bandwidth(
                test_url=args.test_url,
                proxy_url=args.probe_proxy,
                max_bytes=args.max_bytes,
                sample_seconds=args.sample_seconds,
                connect_timeout=args.connect_timeout,
                min_bytes=args.min_bytes,
            )
            results.append(
                ProbeResult(
                    name=name,
                    bandwidth_mbps=mbps,
                    delay_ms=delay_ms,
                    downloaded_bytes=downloaded,
                    transfer_seconds=elapsed,
                )
            )
            print(
                f"  ({idx}/{len(alive)}) {mbps:>7.2f} Mbps | {delay_ms:>5} ms | "
                f"{format_bytes(downloaded):>8} in {elapsed:.2f}s | {name}"
            )
        except Exception as exc:
            print(f"  ({idx}/{len(alive)})  failed      | {delay_ms:>5} ms | {name} ({exc})")

    if not results:
        print("All bandwidth probes failed; leaving selection unchanged.")
        return 1

    ranked = rank_results(results)
    best = ranked[0]
    current_result = next((r for r in ranked if r.name == current_name), None)

    if should_switch(current_result, best, args.bw_tolerance_pct, args.delay_tolerance_ms):
        winner = best
    else:
        assert current_result is not None
        winner = current_result

    # Best-effort: park the probe group on the winner so idle state matches.
    try:
        client.select_proxy(args.probe_group, winner.name)
    except Exception:
        pass

    print_table(ranked, current_name=current_name, winner_name=winner.name)

    if args.dry_run:
        print(f"\nDry run: would select '{winner.name}' ({winner.bandwidth_mbps:.2f} Mbps, {winner.delay_ms} ms).")
        return 0

    if winner.name == current_name:
        print(f"\nKeeping current node '{winner.name}' ({winner.bandwidth_mbps:.2f} Mbps, {winner.delay_ms} ms).")
        return 0

    try:
        client.select_proxy(args.group, winner.name)
    except Exception as exc:
        print(f"\nError: failed to switch '{args.group}' to '{winner.name}': {exc}", file=sys.stderr)
        return 1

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
        default="https://speed.cloudflare.com/__down?bytes=2000000",
        help="Payload URL for Stage 2 bandwidth test (default: %(default)s)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=2_000_000,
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
        default=0,
        help="Optional limit on alive nodes to bandwidth-test; 0 tests all (default: %(default)s)",
    )
    parser.add_argument(
        "--bw-tolerance-pct",
        type=float,
        default=5.0,
        help="Treat bandwidths within this %% as tied and fall back to delay (default: %(default)s)",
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
        help="Measure and print ranking without switching the target group",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    args = build_parser().parse_args(argv)

    if args.once or args.interval <= 0:
        return run_once(args)

    try:
        while True:
            run_once(args)
            print(f"\nSleeping {args.interval}s before next round (Ctrl+C to stop)...")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
