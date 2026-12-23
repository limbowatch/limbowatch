"""The only module that builds HTTP requests.

- Per-host concurrency limits, retries with exponential backoff, Retry-After.
- GitHub primary and secondary rate limits; a request budget for the run (304s are free and
  don't count, FINDINGS F-058). Writes to a GitHub API (issues) are spaced out, because GitHub limits
  content-creating requests to about 80 a minute and 500 an hour (F-146).
- Conditional requests: ETags are only valid for the token that obtained them (the response
  varies by Authorization), so the client exposes a token fingerprint to store alongside them.
- The token is never logged, printed or returned.
- Every attempt, retry and redirect hop goes to `limbowatch.audit` (`--audit-log`, `--show-network`), with its
  status or error. Event hooks, not a wrapping transport: httpx ignores HTTPS_PROXY once given a transport.
- https only. A request to plain http on another machine is refused before it's sent, redirects included, unless
  its host is one the user named with http:// and --allow-insecure-http (`plain_http`). This machine is fine.
- No cookies: one a server sets is neither kept nor sent back (FINDINGS F-225), so a request sends its URL, its
  headers as built here and its body, and nothing a server asked for.
"""

from __future__ import annotations

import asyncio
import codecs
import hashlib
import json
import logging
import time
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, CookiePolicy
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from limbowatch import __version__, audit
from limbowatch.hosts import cleartext

if TYPE_CHECKING:
    from http.cookiejar import Cookie
    from urllib.request import Request

log = logging.getLogger(__name__)
USER_AGENT = f"limbowatch/{__version__} (+https://limbo.watch)"
GITHUB_API = "api.github.com"
IMPATIENT_TIMEOUT = 10.0  # seconds, for `get(..., patient=False)`: one attempt, no waiting (F-193)
GITHUB_WRITE_SPACING = 1.0  # seconds between content-creating requests to one GitHub host (F-146)
HOST_CONCURRENCY = {
    GITHUB_API: 8,
    "api.osv.dev": 16,
    "cveawg.mitre.org": 16,
    "services.nvd.nist.gov": 1,
    "raw.githubusercontent.com": 8,
    "api.deps.dev": 16,
    "rubygems.org": 4,  # its API asks for at most about 10 requests a second
    "packages.ecosyste.ms": 4,  # anonymous: 5,000 an hour, 60 of them listings of more than 250 (F-273)
    "repo.packagist.org": 4,
    "repo1.maven.org": 4,
    "index.golang.org": 2,
    "proxy.golang.org": 8,  # Go module lookups (F-113)
    "packagist.org": 2,
}


class BudgetExhausted(Exception):
    """The run's GitHub request budget (or the primary rate limit) is used up."""


class DeadlineReached(Exception):
    """The run's wall-clock deadline has passed."""


class InsecureRequest(httpx.RequestError):
    """A request to plain http on another machine that the user didn't allow: refused before it was sent."""


class _NoCookies(CookiePolicy):
    """Refuse every cookie: none is stored, none is sent."""

    netscape, rfc2965, hide_cookie2 = True, False, False

    def set_ok(self, cookie: Cookie, request: Request) -> bool:
        return False

    def return_ok(self, cookie: Cookie, request: Request) -> bool:
        return False

    def domain_return_ok(self, domain: str, request: Request) -> bool:
        return False

    def path_return_ok(self, path: str, request: Request) -> bool:
        return False


class ResponseTooLarge(Exception):
    """A capped download (`get(..., max_bytes=…)`) was larger than its cap, counted after decompression."""

    def __init__(self, url: str, max_bytes: int) -> None:
        super().__init__(f"{url} is larger than {max_bytes:,} bytes")
        self.url, self.max_bytes = url, max_bytes


class ArrayItems:
    """The objects of a JSON array, as its bytes arrive. Holds the object being read and little more. Raises
    ValueError for anything else than an array of objects."""

    def __init__(self) -> None:
        self._text = codecs.getincrementaldecoder("utf-8")()
        self._json = json.JSONDecoder()
        self._buf = ""
        self._retry_at = 0  # an unfinished object is tried again once the buffer has doubled: linear, not quadratic
        self._expect = "["  # then "{" or "]" for the first object, "," or "]" after one, "{" after a comma

    def feed(self, data: bytes, final: bool = False) -> Iterator[dict[str, Any]]:
        """The objects that `data` completes. `final`, once, at the end: raises if the array isn't finished."""
        self._buf += self._text.decode(data, final)
        if len(self._buf) < self._retry_at and not final:
            return
        pos, self._retry_at = 0, 0
        while (pos := _skip_space(self._buf, pos)) < len(self._buf):
            c = self._buf[pos]
            if c not in self._expect:
                raise ValueError(f"expected one of {self._expect!r}, got {c!r}")
            if c == "{":
                try:
                    item, pos = self._json.raw_decode(self._buf, pos)
                except ValueError:
                    if final:
                        raise
                    self._retry_at = 2 * (len(self._buf) - pos)
                    break
                self._expect = ",]"
                yield item
            else:
                self._expect = {"[": "{]", ",": "{", "]": " "}[c]
                pos += 1
        self._buf = self._buf[pos:]
        if final and self._expect != " ":
            raise ValueError("the array is cut short")


def _skip_space(s: str, pos: int) -> int:
    while pos < len(s) and s[pos] in " \t\r\n":
        pos += 1
    return pos


def _with_body(r: httpx.Response, body: bytes) -> httpx.Response:
    """`r` with a body already decoded, so it mustn't claim an encoding or the old length."""
    dropped = ("content-encoding", "content-length")
    kept = [(k, v) for k, v in r.headers.multi_items() if k.lower() not in dropped]
    return httpx.Response(r.status_code, headers=kept, content=body, request=r.request)


@dataclass
class Response:
    status: int
    body: Any
    etag: str | None = None
    link: str | None = None
    scopes: str | None = None  # GitHub's x-oauth-scopes: a classic token's scopes (absent for other tokens)

    @property
    def ok(self) -> bool:
        return self.status == 200


@dataclass
class Stats:
    requests: dict[str, int] = field(default_factory=dict)
    github_counted: int = 0
    github_not_modified: int = 0
    failures: int = 0


class HttpClient:
    def __init__(
        self,
        github_token: str | None = None,
        *,
        github_budget: int | None = None,
        deadline: float | None = None,
        nvd_api_key: str | None = None,
        max_rate_limit_wait: float = 900.0,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Any = asyncio.sleep,
        plain_http: Collection[str] = (),
    ) -> None:
        """`plain_http`: hosts the user named with http:// and allowed with --allow-insecure-http."""
        self._token = github_token
        self._plain_http = {h.lower() for h in plain_http}
        self.token_fingerprint = hashlib.sha256(github_token.encode()).hexdigest()[:16] if github_token else "anonymous"
        self.github_budget = github_budget
        self.deadline = deadline
        self._nvd_key = nvd_api_key
        self._nvd_spacing = 0.7 if nvd_api_key else 6.5
        self._nvd_last = 0.0
        self._max_wait = max_rate_limit_wait
        self._sleep = sleep
        self._sems = {h: asyncio.Semaphore(n) for h, n in HOST_CONCURRENCY.items()}
        self._default_sem = asyncio.Semaphore(8)
        self._nvd_lock = asyncio.Lock()
        self._write_locks: dict[str, asyncio.Lock] = {}
        self._write_last: dict[str, float] = {}
        self.stats = Stats()
        self._client = httpx.AsyncClient(
            timeout=60, follow_redirects=True, headers={"User-Agent": USER_AGENT}, transport=transport,
            cookies=CookieJar(policy=_NoCookies()),
            event_hooks={"request": [self._before_send], "response": [_audit_response]},
        )  # fmt: skip

    async def __aenter__(self) -> HttpClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    async def _before_send(self, request: httpx.Request) -> None:
        """Every request, each redirect hop too: timed for the record, and refused if it's plain http that the user
        didn't allow."""
        request.extensions[_STARTED] = time.monotonic()
        if cleartext(str(request.url)) and request.url.host.lower() not in self._plain_http:
            raise InsecureRequest(
                f"refused plain http to {request.url.host}: use https, or name it with http:// and "
                "--allow-insecure-http", request=request,
            )  # fmt: skip

    @property
    def has_github_token(self) -> bool:
        return bool(self._token)

    def budget_left(self) -> int | None:
        return None if self.github_budget is None else self.github_budget - self.stats.github_counted

    def _check_deadline(self) -> None:
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise DeadlineReached

    async def get(
        self,
        url: str,
        *,
        etag: str | None = None,
        json_body: Any = None,
        raw: bool = False,
        max_bytes: int | None = None,
        patient: bool = True,
        anonymous: bool = False,
        fields: Collection[str] | None = None,
    ) -> Response:
        """GET (or POST with `json_body`). Returns status 304 with no body when `etag` still matches.

        With `raw`, the body is the response bytes (e.g. a zip), and `etag` is sent to any host. `max_bytes` caps a
        GET: the body is streamed and ResponseTooLarge raised once it passes the cap, so a huge or decompressing
        response can't exhaust memory (FINDINGS F-192). `patient=False` makes one attempt with a short timeout and
        returns whatever comes back (a rate limit, an error, nothing) at once: no retries, no waiting. `anonymous`
        leaves the GitHub token out. `fields`: the answer is a JSON array of objects, of which only these fields are
        wanted: it's read as a stream, one object at a time, and the rest is never held in memory (FINDINGS F-270).
        """
        self._check_deadline()
        parts = urlsplit(url)
        host, secure = parts.hostname or "", parts.scheme == "https"  # the GitHub token and NVD key go over https only
        is_gh = host == GITHUB_API
        if is_gh and (left := self.budget_left()) is not None and left <= 0:
            raise BudgetExhausted
        headers: dict[str, str] = {}
        if is_gh:
            headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
            if self._token and not anonymous and secure:
                headers["Authorization"] = f"Bearer {self._token}"
            if etag:
                headers["If-None-Match"] = etag
        elif raw and etag:
            headers["If-None-Match"] = etag
        if host == "services.nvd.nist.gov":
            if self._nvd_key and secure:
                headers["apiKey"] = self._nvd_key
            async with self._nvd_lock:  # NVD: one request per spacing interval
                wait = self._nvd_last + self._nvd_spacing - time.monotonic()
                if wait > 0:
                    await self._sleep(wait)
                self._nvd_last = time.monotonic()
        sem = self._sems.get(host, self._default_sem)
        async with sem:
            r = await self._send(url, headers, json_body, is_gh, max_bytes, patient, fields)
        self.stats.requests[host] = self.stats.requests.get(host, 0) + 1
        if r is None:
            self.stats.failures += 1
            return Response(-1, None)
        if is_gh:
            if r.status_code == 304:
                self.stats.github_not_modified += 1
            else:
                self.stats.github_counted += 1
        if r.status_code == 304:
            return Response(304, None, etag=etag)
        if raw:
            return Response(r.status_code, r.content, etag=r.headers.get("etag"), link=r.headers.get("link"))
        try:
            body: Any = r.json()
        except ValueError:
            body = r.text
        return Response(r.status_code, body, etag=r.headers.get("etag"), link=r.headers.get("link"))

    async def request(
        self,
        method: str,
        url: str,
        *,
        auth: tuple[str, str] | None,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        github: bool = False,
    ) -> Response:
        """A request to a code host (GitLab, Gitea, GitHub): any method, a caller-supplied auth header (or none,
        for public data).

        The header value is a token; it's sent only to `url`'s host and never logged. Redirects to another
        host aren't followed with it (httpx drops Authorization on a cross-origin redirect).

        `github`: the host is a GitHub API (api.github.com is known; pass it for Enterprise Server). Its rate
        limits are waited out like the advisory path's, raising BudgetExhausted when the wait would be longer
        than `max_rate_limit_wait`, and writes are spaced GITHUB_WRITE_SPACING apart (F-146).
        """
        self._check_deadline()
        host = urlsplit(url).hostname or ""
        is_gh = github or host == GITHUB_API
        writes = is_gh and method.upper() not in ("GET", "HEAD", "OPTIONS")
        # A POST creates (an issue, a comment): once the server may have taken it, a retry could make two. Only a
        # connection that never opened, a 429 or a rate limit (refused, so not taken) is retried.
        once = method.upper() == "POST"
        r: httpx.Response | None = None
        headers = {auth[0]: auth[1]} if auth else {}
        last = 4
        async with self._sems.get(host, self._default_sem):
            for attempt in range(last + 1):
                if attempt:
                    self._check_deadline()
                if writes:
                    await self._space_write(host)
                try:
                    r = await self._client.request(method, url, headers=headers, json=json_body,
                                                   params=params)  # fmt: skip
                except httpx.HTTPError as e:
                    _audit_error(e, method, url)
                    log.warning("http error", extra={"host": host, "error": type(e).__name__, "attempt": attempt})
                    if isinstance(e, InsecureRequest):
                        r = None
                        break  # refused, not failed: trying again would be refused again
                    if once and not isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout)):
                        r = None
                        break  # it may have been taken: reported as failed; the next run sees what's there
                    if attempt < last:
                        await self._sleep(min(30, 2**attempt))
                    continue
                if is_gh and r.status_code in (403, 429) and (wait := _github_wait(r, attempt)) is not None:
                    if wait > self._max_wait or attempt == last:
                        raise BudgetExhausted  # callers stop and say what's left, rather than fail (F-146)
                    log.info("github rate limit; waiting", extra={"seconds": round(wait)})
                    await self._sleep(wait)
                    continue
                retry = r.status_code == 429 or (r.status_code in (502, 503, 504) and not once)
                if retry and attempt < last:
                    await self._sleep(min(60, int(r.headers.get("retry-after", 2 ** (attempt + 1)))))
                    continue
                break
        self.stats.requests[host] = self.stats.requests.get(host, 0) + 1
        if r is None:
            self.stats.failures += 1
            return Response(-1, None)
        try:
            body: Any = r.json()
        except ValueError:
            body = r.text
        return Response(r.status_code, body, etag=r.headers.get("etag"), link=r.headers.get("link"),
                        scopes=r.headers.get("x-oauth-scopes"))  # fmt: skip

    async def _send(
        self,
        url: str,
        headers: dict[str, str],
        json_body: Any,
        is_gh: bool,
        max_bytes: int | None = None,
        patient: bool = True,
        fields: Collection[str] | None = None,
    ) -> httpx.Response | None:
        why = ""
        for attempt in range(6):
            self._check_deadline()
            try:
                if json_body is not None:
                    r = await self._client.post(url, headers=headers, json=json_body)
                elif max_bytes is not None:
                    r = await self._get_capped(url, headers, max_bytes)
                elif fields is not None:
                    r = await self._get_fields(url, headers, fields)
                elif not patient:
                    r = await self._client.get(url, headers=headers, timeout=IMPATIENT_TIMEOUT)
                else:
                    r = await self._client.get(url, headers=headers)
            except httpx.HTTPError as e:
                _audit_error(e, "GET" if json_body is None else "POST", url)
                log.warning("http error", extra={"url": url, "error": type(e).__name__, "attempt": attempt})
                if not patient or isinstance(e, InsecureRequest):
                    return None
                why = type(e).__name__
                await self._sleep(min(60, 2**attempt))
                continue
            if not patient:
                return r
            if r.status_code in (403, 429, 500, 502, 503, 504):
                why = f"HTTP {r.status_code}, retry-after {r.headers.get('retry-after')}: {r.text[:300]!r}"
            if is_gh and r.status_code in (403, 429):
                if r.headers.get("x-ratelimit-remaining") == "0":
                    await self._wait_for_reset(r)
                    continue
                if "retry-after" in r.headers or "secondary rate limit" in r.text.lower():
                    await self._sleep(int(r.headers.get("retry-after", 60)) + 1)
                    continue
            if r.status_code in (429, 500, 502, 503, 504):
                await self._sleep(min(60, int(r.headers.get("retry-after", 2 ** (attempt + 1)))))
                continue
            if is_gh and int(r.headers.get("x-ratelimit-remaining", "1000")) < 20:
                await self._wait_for_reset(r)
            return r
        # in the message, not `extra`, which the command line doesn't show: a limit went unseen for weeks (F-273)
        log.warning("gave up on %s after 6 attempts: %s", urlsplit(url).hostname, why)
        return None

    async def _get_capped(self, url: str, headers: dict[str, str], max_bytes: int) -> httpx.Response:
        """A GET whose body is read at most `max_bytes` (after decompression) before ResponseTooLarge."""
        async with self._client.stream("GET", url, headers=headers) as r:
            declared = r.headers.get("content-length", "")
            if declared.isdigit() and int(declared) > max_bytes and "content-encoding" not in r.headers:
                raise ResponseTooLarge(url, max_bytes)
            body = bytearray()
            async for chunk in r.aiter_bytes():  # decoded: a compressed response counts at its real size
                body += chunk
                if len(body) > max_bytes:
                    raise ResponseTooLarge(url, max_bytes)
            return _with_body(r, bytes(body))

    async def _get_fields(self, url: str, headers: dict[str, str], fields: Collection[str]) -> httpx.Response:
        """A GET of a JSON array of objects, keeping only `fields` of each. An answer that isn't one, or is cut
        short, comes back with an empty body, which no caller takes for a page."""
        async with self._client.stream("GET", url, headers=headers) as r:
            if r.status_code != 200:
                await r.aread()
                return r
            items = ArrayItems()
            kept: list[dict[str, Any]] = []
            try:
                async for chunk in r.aiter_bytes():
                    kept += [{k: i[k] for k in fields if k in i} for i in items.feed(chunk)]
                kept += [{k: i[k] for k in fields if k in i} for i in items.feed(b"", final=True)]
            except ValueError as e:
                log.warning("not a JSON array of objects", extra={"url": url, "error": str(e)[:200]})
                return _with_body(r, b"")
            return _with_body(r, json.dumps(kept).encode())

    async def _space_write(self, host: str) -> None:
        lock = self._write_locks.setdefault(host, asyncio.Lock())
        async with lock:
            wait = self._write_last.get(host, -GITHUB_WRITE_SPACING) + GITHUB_WRITE_SPACING - time.monotonic()
            if wait > 0:
                await self._sleep(wait)
            self._write_last[host] = time.monotonic()

    async def _wait_for_reset(self, r: httpx.Response) -> None:
        wait = max(5.0, float(r.headers.get("x-ratelimit-reset", time.time() + 60)) - time.time() + 5)
        if wait > self._max_wait:
            raise BudgetExhausted
        log.info("github rate limit low; waiting", extra={"seconds": round(wait)})
        await self._sleep(wait)


_STARTED = "limbowatch.started"


async def _audit_response(response: httpx.Response) -> None:
    if audit.active():
        req = response.request
        audit.http(req.method, str(req.url), status=response.status_code, ms=_elapsed(req), credential=_credential(req),
                   sent_bytes=_sent(req), body=_body(req))  # fmt: skip


def _audit_error(e: httpx.HTTPError, method: str, url: str) -> None:
    """A request that got no response (no hook sees it): the request httpx built, where there is one."""
    if not audit.active():
        return
    try:
        req: httpx.Request | None = e.request
    except RuntimeError:
        req = None
    if req is None:
        audit.http(method, url, error=type(e).__name__)
    else:
        audit.http(req.method, str(req.url), error=type(e).__name__, ms=_elapsed(req), credential=_credential(req),
                   sent_bytes=_sent(req), body=_body(req))  # fmt: skip


def _elapsed(req: httpx.Request) -> float | None:
    started = req.extensions.get(_STARTED)
    return None if started is None else (time.monotonic() - started) * 1000


def _credential(req: httpx.Request) -> str | None:
    """The name (never the value) of a header that carries a credential."""
    names = [k for k in req.headers if k.lower() in audit.CREDENTIAL_HEADERS]
    return ", ".join(names) or None


def _sent(req: httpx.Request) -> int | None:
    try:
        return len(req.content)
    except httpx.RequestNotRead:
        return None


def _body(req: httpx.Request) -> bytes | None:
    try:
        return req.content or None
    except httpx.RequestNotRead:
        return None


def _github_wait(r: httpx.Response, attempt: int) -> float | None:
    """Seconds to wait before retrying a GitHub 403/429, or None when it isn't a rate limit (F-146): the primary
    limit's reset time, else `retry-after`, else a minute doubling per attempt for a secondary limit."""
    if r.headers.get("x-ratelimit-remaining") == "0":
        return max(5.0, float(r.headers.get("x-ratelimit-reset", time.time() + 60)) - time.time() + 5)
    if "retry-after" in r.headers:
        try:
            return float(r.headers["retry-after"]) + 1
        except ValueError:
            return 60.0
    if "secondary rate limit" in r.text.lower():
        return 60.0 * 2.0**attempt
    return None
