"""When Origin's event loop stops turning, every thread's stack goes to the service log.

Origin is one process on one event loop, so anything that holds the loop (synchronous work in an
`async` route, an import that waits on the disk, a stopped process) stops every request at once
and leaves no line of its own. This watch is how such a stall names its cause.

A task wakes every `TICK_S` seconds and re-arms `faulthandler.dump_traceback_later`. While the loop
turns, the timer is pushed back before it fires. If the loop is held for `STALL_S` seconds, the
timer fires on faulthandler's own C thread, which needs neither the loop nor the GIL, and writes
every thread's stack to stdout, the stream Origin's log handlers write to
(`uvicorn_log_config.json`), so the stacks sit in the service log among its lines. When the loop
turns again, a warning says how long it was held.
"""

from __future__ import annotations

import asyncio
import faulthandler
import logging
import sys
import time
from typing import IO, Optional

logger = logging.getLogger(__name__)

#: Seconds the loop may be held before every thread's stack is written. A request's own work is
#: well under this; the slowest step, a key derivation, runs on a worker thread, not the loop.
STALL_S = 20.0

#: Seconds between the task's wakes.
TICK_S = 1.0


async def watch(stall_s: float = STALL_S, tick_s: float = TICK_S,
                file: Optional[IO] = None) -> None:
    """Run until cancelled. `file` must have a real file descriptor; stdout is the default."""
    out = file if file is not None else sys.stdout
    try:
        out.fileno()
    except (AttributeError, OSError, ValueError):
        logger.info("event-loop watch off: the log stream has no file descriptor")
        return
    last = time.monotonic()
    try:
        while True:
            faulthandler.dump_traceback_later(stall_s, repeat=False, file=out, exit=False)
            await asyncio.sleep(tick_s)
            now = time.monotonic()
            held = now - last - tick_s
            if held >= stall_s:
                logger.warning("event loop was held for %.1f s; every thread's stack at %.0f s "
                               "is in the log above", held, stall_s)
            last = now
    finally:
        faulthandler.cancel_dump_traceback_later()
