"""A held event loop writes every thread's stack, and a turning one writes nothing (B-2015)."""

from __future__ import annotations

import asyncio
import logging
import tempfile
import time

from origin.services import loop_watch


def _hold_the_loop_for(seconds: float) -> None:
    time.sleep(seconds)


async def _run(hold_s: float, caplog) -> str:
    with tempfile.TemporaryFile(mode="w+") as out:
        task = asyncio.create_task(loop_watch.watch(stall_s=0.4, tick_s=0.05, file=out))
        await asyncio.sleep(0.2)
        if hold_s:
            _hold_the_loop_for(hold_s)
        await asyncio.sleep(0.2)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        out.seek(0)
        return out.read()


def test_a_held_loop_writes_the_stack_that_holds_it(caplog):
    caplog.set_level(logging.WARNING, logger=loop_watch.__name__)
    text = asyncio.run(_run(1.0, caplog))
    assert "_hold_the_loop_for" in text
    assert any("event loop was held" in r.getMessage() for r in caplog.records)


def test_a_turning_loop_writes_nothing(caplog):
    caplog.set_level(logging.WARNING, logger=loop_watch.__name__)
    text = asyncio.run(_run(0, caplog))
    assert text == ""
    assert not any("event loop was held" in r.getMessage() for r in caplog.records)


def test_origin_starts_the_watch():
    from pathlib import Path

    src = (Path(loop_watch.__file__).resolve().parents[1] / "main.py").read_text(encoding="utf-8")
    assert "loop_watch.watch()" in src
