#!/usr/bin/env python3

import argparse
import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import aiohttp


MAX_RATE = 30.0
MAX_DURATION = 300
MAX_CONCURRENCY = 20
REPORT_INTERVAL = 1.0


@dataclass
class Stats:
    started_at: float = 0.0
    sent: int = 0
    successful: int = 0
    failed: int = 0
    last_report_sent: int = 0
    last_report_at: float = 0.0

    def elapsed(self) -> float:
        return max(0.001, time.monotonic() - self.started_at)

    def rps(self) -> float:
        return self.sent / self.elapsed()

    def current_rps(self) -> float:
        now = time.monotonic()
        interval = max(0.001, now - self.last_report_at)
        current = (self.sent - self.last_report_sent) / interval
        self.last_report_sent = self.sent
        self.last_report_at = now
        return current


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Send controlled continuous HTTP traffic to a local test application."
    )
    parser.add_argument("--url", default="http://127.0.0.1:8000/",
                        help="Local target URL")
    parser.add_argument("--duration", type=int, default=30,
                        help="Duration in seconds (1-300)")
    parser.add_argument("--concurrency", "--clients", dest="concurrency",
                        type=int, default=5,
                        help="Concurrent requests (1-20)")
    parser.add_argument("--rate", type=float, default=10.0,
                        help="Aggregate request rate (0.1-30 requests/second)")
    parser.add_argument("--allow-cidr", action="append", default=[],
                        help="Authorised private subnet, repeatable")
    return parser.parse_args()


async def validate_target(url: str, allowed_cidrs: list[str]) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target must be a valid http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not permitted.")

    networks = []
    for cidr in allowed_cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid --allow-cidr value: {cidr}") from exc
        if not network.is_private:
            raise ValueError("Only private network CIDRs may be authorised.")
        networks.append(network)

    host = parsed.hostname.lower()
    if host == "localhost":
        return
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        loop = asyncio.get_running_loop()
        try:
            records = await loop.getaddrinfo(
                host,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve target host: {host}") from exc
        addresses = {ipaddress.ip_address(record[4][0]) for record in records}

    for address in addresses:
        if address.is_loopback:
            continue
        if not address.is_private:
            raise ValueError(f"Public target is not permitted: {address}")
        if not any(address in network for network in networks):
            raise ValueError(
                f"{address} is private but not explicitly authorised. "
                "Use --allow-cidr."
            )


def app_origin(url: str) -> str:
    parsed = urlparse(url)
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{parsed.hostname}{port}"


async def call_app(session: aiohttp.ClientSession, origin: str, action: str) -> bool:
    try:
        async with session.post(f"{origin}/api/simulation/{action}", timeout=2) as response:
            return response.status == 200
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        return False


async def call_app_json(
    session: aiohttp.ClientSession,
    origin: str,
    action: str,
) -> dict:
    try:
        async with session.post(
            f"{origin}/api/simulation/{action}",
            timeout=2,
        ) as response:
            if response.status != 200:
                return {}
            return await response.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        return {}


async def worker(
    session: aiohttp.ClientSession,
    url: str,
    stop_event: asyncio.Event,
    stats: Stats,
    worker_interval: float,
) -> None:
    while not stop_event.is_set():
        started = time.monotonic()
        stats.sent += 1
        try:
            async with session.get(url) as response:
                await response.read()
                if 200 <= response.status < 400:
                    stats.successful += 1
                else:
                    stats.failed += 1
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            stats.failed += 1

        remaining = worker_interval - (time.monotonic() - started)
        if remaining > 0:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=remaining)
            except asyncio.TimeoutError:
                pass


def print_stats(
    stats: Stats,
    final: bool = False,
    current_rps: float | None = None,
) -> None:
    label = "FINAL" if final else "LIVE"
    rate_text = (
        f"Current RPS: {current_rps:6.2f} | "
        if current_rps is not None
        else ""
    )
    print(
        f"\r[{label}] Time: {stats.elapsed():6.1f}s | "
        f"Requests sent: {stats.sent:6d} | "
        f"Successful: {stats.successful:6d} | "
        f"Failed: {stats.failed:6d} | "
        f"{rate_text}Average RPS: {stats.rps():6.2f}",
        flush=True,
    )


async def run(args: argparse.Namespace) -> None:
    await validate_target(args.url, args.allow_cidr)
    stop_event = asyncio.Event()
    stats = Stats(started_at=time.monotonic(),
                  last_report_at=time.monotonic())

    print("Controlled continuous DDoS demonstration traffic")
    print(f"Target: {args.url}")
    print(f"Duration: {args.duration}s | Concurrency: {args.concurrency} | "
          f"Rate: {args.rate:.1f} req/s")
    print("Press Ctrl+C to stop.")

    timeout = aiohttp.ClientTimeout(total=10)
    connector = aiohttp.TCPConnector(limit=args.concurrency)
    headers = {
        "User-Agent": "DDoS-Defense-Controlled-Simulator/1.0",
    }

    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers=headers,
    ) as session:
        origin = app_origin(args.url)
        demo_started = False
        demo_token = ""
        for _ in range(3):
            start_result = await call_app_json(session, origin, "start")
            if start_result.get("active"):
                demo_token = str(start_result.get("token", ""))
                demo_started = bool(demo_token)
            if demo_started:
                session.headers["X-Telemetry-Session"] = demo_token
                break
            await asyncio.sleep(0.25)
        if not demo_started:
            print("Warning: demo start API was not reachable.")
        workers = [
            asyncio.create_task(worker(
                session,
                args.url,
                stop_event,
                stats,
                args.concurrency / args.rate,
            ))
            for _ in range(args.concurrency)
        ]

        heartbeat_task = asyncio.create_task(
            heartbeat(session, origin, stop_event)
        )
        reporter_task = asyncio.create_task(
            reporter(stats, stop_event)
        )
        try:
            await asyncio.sleep(args.duration)
        finally:
            stop_event.set()
            heartbeat_task.cancel()
            reporter_task.cancel()
            await asyncio.gather(
                heartbeat_task,
                reporter_task,
                *workers,
                return_exceptions=True,
            )
            await call_app(session, origin, "stop")

    print()
    print_stats(stats, final=True)


async def heartbeat(
    session: aiohttp.ClientSession,
    origin: str,
    stop_event: asyncio.Event,
) -> None:
    while not stop_event.is_set():
        await call_app(session, origin, "heartbeat")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            pass


async def reporter(stats: Stats, stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        current_rps = stats.current_rps()
        print_stats(stats, current_rps=current_rps)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=REPORT_INTERVAL)
        except asyncio.TimeoutError:
            pass


def main() -> None:
    args = parse_args()
    if not 1 <= args.duration <= MAX_DURATION:
        raise SystemExit(f"Duration must be between 1 and {MAX_DURATION} seconds.")
    if not 1 <= args.concurrency <= MAX_CONCURRENCY:
        raise SystemExit(
            f"Concurrency must be between 1 and {MAX_CONCURRENCY}."
        )
    if not 0.1 <= args.rate <= MAX_RATE:
        raise SystemExit(
            f"Rate must be between 0.1 and {MAX_RATE} requests/second."
        )

    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        print("\nSimulation stopped.")
    except ValueError as exc:
        raise SystemExit(f"Target validation failed: {exc}") from exc


if __name__ == "__main__":
    main()
