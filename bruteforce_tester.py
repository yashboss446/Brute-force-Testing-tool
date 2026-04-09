#!/usr/bin/env python3
"""
Bruteforce testing tool — for authorized lab targets only.

Use only against systems you own or have explicit written permission to test.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import urlparse

import requests
import urllib3
from requests import Response
from urllib3.exceptions import InsecureRequestWarning


@dataclass
class AttemptResult:
    password: str
    ok: bool
    status_code: int
    elapsed_s: float
    snippet: str


class GlobalRateLimiter:
    """Enforce a minimum interval between any two requests (all threads)."""

    def __init__(self, min_interval_s: float) -> None:
        self._min = max(0.0, min_interval_s)
        self._lock = threading.Lock()
        self._last = 0.0

    def acquire(self) -> None:
        if self._min <= 0:
            return
        with self._lock:
            now = time.monotonic()
            wait_s = self._min - (now - self._last)
            if wait_s > 0:
                time.sleep(wait_s)
            self._last = time.monotonic()


def load_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if s and not s.startswith("#"):
            lines.append(s)
    return lines


def build_session(insecure: bool) -> requests.Session:
    s = requests.Session()
    s.verify = not insecure
    s.headers.update(
        {
            "User-Agent": "BruteforceTestingTool/1.0 (+authorized lab only)",
            "Accept": "*/*",
        }
    )
    return s


def session_post(
    session: requests.Session,
    url: str,
    data: dict[str, str],
    allow_redirects: bool,
    timeout: float,
) -> Response:
    return session.post(
        url,
        data=data,
        timeout=timeout,
        allow_redirects=allow_redirects,
    )


def evaluate_success(
    resp: Response,
    success_status: set[int],
    success_contains: Optional[str],
    failure_contains: Optional[str],
) -> bool:
    body = ""
    try:
        body = resp.text or ""
    except Exception:
        body = ""

    if failure_contains and failure_contains in body:
        return False
    if resp.status_code in success_status:
        if success_contains is None:
            return True
        return success_contains in body
    if success_contains and success_contains in body:
        return True
    return False


def try_login(
    session: requests.Session,
    url: str,
    user_field: str,
    pass_field: str,
    username: str,
    password: str,
    extra_data: dict[str, str],
    allow_redirects: bool,
    timeout: float,
    success_status: set[int],
    success_contains: Optional[str],
    failure_contains: Optional[str],
    rate_limiter: GlobalRateLimiter,
) -> AttemptResult:
    rate_limiter.acquire()
    data = {**extra_data, user_field: username, pass_field: password}
    start = time.perf_counter()
    resp = session_post(
        session, url, data, allow_redirects=allow_redirects, timeout=timeout
    )
    elapsed = time.perf_counter() - start
    ok = evaluate_success(resp, success_status, success_contains, failure_contains)
    snippet = (resp.text or "")[:200].replace("\n", " ").replace("\r", " ")
    return AttemptResult(
        password=password,
        ok=ok,
        status_code=resp.status_code,
        elapsed_s=elapsed,
        snippet=snippet,
    )


def parse_extra_fields(pairs: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in pairs:
        if "=" not in p:
            raise argparse.ArgumentTypeError(f"Expected key=value, got: {p!r}")
        k, v = p.split("=", 1)
        k = k.strip()
        if not k:
            raise argparse.ArgumentTypeError(f"Empty key in: {p!r}")
        out[k] = v
    return out


def parse_status_codes(s: str) -> set[int]:
    parts = [p.strip() for p in s.split(",") if p.strip()]
    codes: set[int] = set()
    for p in parts:
        codes.add(int(p))
    return codes


def is_local_target(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return False
    if not parsed.hostname:
        return False

    host = parsed.hostname.lower()
    if host == "localhost":
        return True

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback


def run() -> int:
    parser = argparse.ArgumentParser(
        prog="bruteforce_tester",
        description=(
            "Bruteforce testing tool: HTTP form login testing for authorized lab targets only. "
            "Do not use against systems without explicit permission."
        ),
    )
    parser.add_argument("url", help="Login POST URL (e.g. http://127.0.0.1:5000/login)")
    parser.add_argument("--username", required=True, help="Fixed username to test")
    parser.add_argument(
        "--wordlist",
        type=Path,
        required=True,
        help="Path to password list (one per line, # comments ignored)",
    )
    parser.add_argument("--user-field", default="username", help="Form field name for username")
    parser.add_argument("--pass-field", default="password", help="Form field name for password")
    parser.add_argument(
        "--data",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Extra form fields (repeatable), e.g. --data csrf_token=abc",
    )
    parser.add_argument("--max-workers", type=int, default=4, help="Max concurrent threads (default: 4)")
    parser.add_argument(
        "--min-interval",
        type=float,
        default=0.0,
        help="Minimum seconds between any two requests across all threads (rate awareness)",
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout seconds")
    parser.add_argument("--insecure", action="store_true", help="Skip TLS verification (lab self-signed certs)")
    parser.add_argument(
        "--no-follow-redirects",
        action="store_true",
        help="Do not follow redirects (useful when success is a 302)",
    )
    parser.add_argument(
        "--success-status",
        default="200",
        help="Comma-separated HTTP status codes treated as success unless failure text matches (default: 200)",
    )
    parser.add_argument(
        "--success-contains",
        default=None,
        help="Substring that must appear in the response body for success (optional)",
    )
    parser.add_argument(
        "--failure-contains",
        default=None,
        help="If this substring appears in the body, the attempt is treated as failure",
    )
    parser.add_argument(
        "--stop-on-success",
        action="store_true",
        help="Stop all workers after the first successful attempt",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Append detailed attempt log to this file",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="DEBUG logging")

    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    log = logging.getLogger("bruteforce_tester")

    if args.max_workers < 1:
        log.error("--max-workers must be >= 1")
        return 2
    if not is_local_target(args.url):
        log.error(
            "Safety block: target must be localhost/loopback (e.g. http://127.0.0.1:5000/login). "
            "This tool is restricted to local lab testing."
        )
        return 2

    print(
        "\n*** Bruteforce Testing Tool — AUTHORIZED USE ONLY ***\n"
        "Use only on systems you own or have explicit written permission to test.\n",
        file=sys.stderr,
    )

    if args.insecure:
        urllib3.disable_warnings(category=InsecureRequestWarning)

    try:
        extra = parse_extra_fields(list(args.data))
        success_status = parse_status_codes(args.success_status)
    except (argparse.ArgumentTypeError, ValueError) as e:
        log.error("%s", e)
        return 2

    if not args.wordlist.is_file():
        log.error("Wordlist not found: %s", args.wordlist)
        return 2

    passwords = load_lines(args.wordlist)
    if not passwords:
        log.error("Wordlist is empty: %s", args.wordlist)
        return 2

    rate_limiter = GlobalRateLimiter(args.min_interval)
    stop_event = threading.Event()
    success_password: list[str] = []
    file_lock = threading.Lock()

    def log_attempt(r: AttemptResult) -> None:
        line = (
            f"password={r.password!r} ok={r.ok} status={r.status_code} "
            f"elapsed_s={r.elapsed_s:.3f} snippet={r.snippet!r}"
        )
        if r.ok:
            log.info("SUCCESS %s", line)
        else:
            log.info("fail %s", line)
        if args.log_file:
            with file_lock:
                with args.log_file.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")

    passwords_iter: Iterator[str] = iter(passwords)
    iter_lock = threading.Lock()

    def next_password() -> Optional[str]:
        with iter_lock:
            return next(passwords_iter, None)

    def worker() -> None:
        session = build_session(args.insecure)
        try:
            while not stop_event.is_set():
                pw = next_password()
                if pw is None:
                    break
                if stop_event.is_set():
                    break
                try:
                    result = try_login(
                        session=session,
                        url=args.url,
                        user_field=args.user_field,
                        pass_field=args.pass_field,
                        username=args.username,
                        password=pw,
                        extra_data=extra,
                        allow_redirects=not args.no_follow_redirects,
                        timeout=args.timeout,
                        success_status=success_status,
                        success_contains=args.success_contains,
                        failure_contains=args.failure_contains,
                        rate_limiter=rate_limiter,
                    )
                except requests.RequestException as e:
                    log.warning("Request failed for password=%r: %s", pw, e)
                    continue
                log_attempt(result)
                if args.stop_on_success and result.ok:
                    stop_event.set()
                    success_password.append(result.password)
                    break
        finally:
            session.close()

    log.info(
        "Starting run: url=%s user=%s attempts=%d workers=%d min_interval_s=%s",
        args.url,
        args.username,
        len(passwords),
        args.max_workers,
        args.min_interval,
    )

    with ThreadPoolExecutor(max_workers=args.max_workers) as executor:
        futures = [executor.submit(worker) for _ in range(args.max_workers)]
        wait(futures)

    if success_password:
        print(f"\nRecovered password for authorized lab user: {success_password[0]!r}\n")
        return 0
    log.info("Finished without success against provided wordlist.")
    return 1


if __name__ == "__main__":
    raise SystemExit(run())
