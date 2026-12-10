"""`POST /ssf/events`: the push endpoint (RFC 8935) the identity provider's Shared Signals
transmitter sends Security Event Tokens to. See `services.shared_signals`."""
from __future__ import annotations

import httpx
from fastapi import APIRouter, Depends, Request
from jose import JWTError
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from origin.db.session import get_db

shared_signals_router = APIRouter(tags=["shared-signals"])


@shared_signals_router.post("/ssf/events")
async def receive_event(request: Request, db: Session = Depends(get_db)):
    """202 once the event is taken; 400 with RFC 8935's `err` for one that does not verify; 503
    when the provider's keys cannot be read; 404 on a node whose provider sends no shared signals."""
    from origin.services import shared_signals

    token = (await request.body()).decode("utf-8", "replace").strip()
    try:
        ended = shared_signals.receive(db, token)
    except shared_signals.NotOffered:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    except httpx.HTTPError:           # the provider's keys could not be read: send it again later
        return JSONResponse({"detail": "the provider's keys could not be read"}, status_code=503)
    except (JWTError, ValueError) as exc:     # a token that does not verify, or no key signs it
        return JSONResponse({"err": "invalid_request", "description": type(exc).__name__},
                            status_code=400)
    if ended:
        db.commit()
        from origin.services import signout_notice
        await signout_notice.send_now()        # the authority service hears of it at once
    return Response(status_code=202)
