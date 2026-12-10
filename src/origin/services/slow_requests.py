"""Each slow request is logged with its route and how long it held database connections.

A request that takes at least `slow_s()` seconds (`ORIGIN_SLOW_REQUEST_S`, 2 by default) writes one
warning to `agience.origin.slow`:

    slow request: GET /auth/not-before took 7.4 s; held a database connection 7.1 s over 2
    checkouts; pool 5 of 5 checked out

The route is the template the request matches (`/agents/{agent_id}`), or `unmatched`, so no id,
principal or query text reaches the log. The hold is the time between each checkout of a pooled
connection and its return, summed over the request, so the requests holding the pool can be told
apart from the ones waiting on it. The pool figure is read as the request ends.

The hold is counted by the engine's pool events (`watch`), against a holder the middleware puts in
a context variable. A sync dependency runs in a worker thread with a copy of the request's context,
so the copy still points at the same holder, and the checkout records which holder it served.
"""
from __future__ import annotations

import contextvars
import logging
import os
import time
from typing import Any, Optional

logger = logging.getLogger("agience.origin.slow")

#: The holder of the current request's connection time, or None outside a request.
_held: contextvars.ContextVar[Optional["_Hold"]] = contextvars.ContextVar("origin_db_held",
                                                                          default=None)

#: The engines whose pool events are already counted, by id.
_watched: set = set()

#: The engine whose pool a slow line describes (the last one watched: Origin has one).
_engine: Any = None


def slow_s() -> float:
    """The time at which a request counts as slow, in seconds (`ORIGIN_SLOW_REQUEST_S`)."""
    try:
        return float(os.getenv("ORIGIN_SLOW_REQUEST_S", "2") or 2)
    except ValueError:
        return 2.0


class _Hold:
    """One request's connection time: seconds held, and how many checkouts they came from."""

    __slots__ = ("seconds", "checkouts")

    def __init__(self) -> None:
        self.seconds = 0.0
        self.checkouts = 0


def watch(engine) -> None:
    """Count each pooled connection's hold against the request that checked it out."""
    global _engine
    from sqlalchemy import event

    _engine = engine
    if id(engine) in _watched:
        return
    _watched.add(id(engine))

    @event.listens_for(engine, "checkout")
    def _out(_dbapi_conn, record, _proxy) -> None:
        hold = _held.get()
        if hold is not None:
            record.info["origin_hold"] = (hold, time.monotonic())

    @event.listens_for(engine, "checkin")
    def _in(_dbapi_conn, record) -> None:
        if record is None:
            return
        hold, since = record.info.pop("origin_hold", (None, None))
        if hold is not None:
            hold.seconds += time.monotonic() - since
            hold.checkouts += 1


def route_of(scope: dict) -> str:
    """The route template the request matches, or `unmatched`.

    Asked of the app's routes, only for a request already found slow: a `call_next` middleware
    between this one and the router passes the router a scope of its own, so the route the router
    matched is not in the scope this middleware holds."""
    from starlette.routing import Match

    routes = getattr(getattr(scope.get("app"), "router", None), "routes", None) or ()
    partial = None
    for route in routes:
        try:
            match, _child = route.matches(scope)
        except Exception:                       # a route that cannot judge this scope is passed by
            continue
        path = getattr(route, "path", None)
        if not isinstance(path, str) or not path:
            continue
        if match == Match.FULL:
            return path
        if match == Match.PARTIAL and partial is None:
            partial = path
    return partial or "unmatched"


def _pool() -> str:
    pool = getattr(_engine, "pool", None)
    out, size = getattr(pool, "checkedout", None), getattr(pool, "size", None)
    if callable(out) and callable(size):
        try:
            return "pool %d of %d checked out" % (out(), size())
        except Exception:                       # a pool that cannot say leaves the line whole
            pass
    return "pool unknown"


class SlowRequests:
    """ASGI middleware: logs each HTTP request that takes at least `slow_s()` seconds."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        hold = _Hold()
        token = _held.set(hold)
        started = time.monotonic()
        try:
            return await self.app(scope, receive, send)
        finally:
            _held.reset(token)
            took = time.monotonic() - started
            if took >= slow_s():
                logger.warning(
                    "slow request: %s %s took %.1f s; held a database connection %.1f s over %d "
                    "checkouts; %s", scope.get("method", ""), route_of(scope), took, hold.seconds,
                    hold.checkouts, _pool())
