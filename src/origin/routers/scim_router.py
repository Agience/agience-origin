"""Origin /scim/v2: the SCIM 2.0 service an identity provider provisions people and groups through.

Users and Groups (list with an `eq` filter and paging, get, create, replace, PatchOp, delete), and
the discovery documents ServiceProviderConfig, ResourceTypes and Schemas. Every route authenticates
the provider through `get_scim_provider` (its bearer credential, `services.scim`), and no other
route accepts that credential. Answers are `application/scim+json`; a `scim.ScimError` raised
anywhere, the credential check included, is answered as the SCIM error body (`scim_error_handler`,
registered on the app).
"""
from __future__ import annotations

from typing import Optional

import bcrypt
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from origin.db.session import get_db
from origin.services import scim
from origin.services.auth_service import run_kdf

SCIM_TYPE = "application/scim+json"

scim_router = APIRouter(prefix="/scim/v2", tags=["scim"])


def _answer(body, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, media_type=SCIM_TYPE,
                        headers={"Cache-Control": "no-store"})


async def scim_error_handler(request: Request, e: scim.ScimError) -> JSONResponse:
    headers = {"WWW-Authenticate": 'Bearer realm="scim"'} if e.status == 401 else None
    return JSONResponse(e.body(), status_code=e.status, media_type=SCIM_TYPE, headers=headers)


def _base(request: Request) -> str:
    return str(request.base_url).rstrip("/") + scim_router.prefix


async def get_scim_provider(request: Request, db: Session = Depends(get_db)) -> str:
    """The SCIM authenticator: the calling provider's name (`scim:<client_id>`), from its bearer
    credential `<client_id>:<secret>` (a server credential with the `scim` scope)."""
    header = request.headers.get("authorization") or ""
    client_id, secret = scim.split_bearer(header)
    row = scim.credential_row(db, client_id)
    if not scim.remembered(header, client_id):
        stored = row.secret_hash.encode()
        if not await run_kdf(bcrypt.checkpw, secret.encode(), stored):
            raise scim.ScimError(401, "unknown, inactive or not a SCIM credential")
        scim.remember(header, client_id)
    return scim.provider_of(client_id)


async def _body(request: Request) -> dict:
    try:
        got = await request.json()
    except ValueError:
        raise scim.ScimError(400, "the body is not JSON", "invalidSyntax")
    if not isinstance(got, dict):
        raise scim.ScimError(400, "the body is a JSON object", "invalidSyntax")
    return got


def _int(value: Optional[str], name: str) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except ValueError:
        raise scim.ScimError(400, f"{name} is a number", "invalidValue")


def _list_of(found: list) -> dict:
    return {"schemas": [scim.LIST], "totalResults": len(found), "startIndex": 1,
            "itemsPerPage": len(found), "Resources": found}


Provider = Depends(get_scim_provider)


# -- discovery ---------------------------------------------------------------------------------------

@scim_router.get("/ServiceProviderConfig")
async def service_provider_config(request: Request, provider: str = Provider):
    return _answer(scim.service_provider_config(_base(request)))


@scim_router.get("/ResourceTypes")
async def resource_types(request: Request, provider: str = Provider):
    return _answer(_list_of(scim.resource_types(_base(request))))


@scim_router.get("/Schemas")
async def schemas(request: Request, provider: str = Provider):
    return _answer(_list_of(scim.schemas(_base(request))))


# -- users ------------------------------------------------------------------------------------------

@scim_router.get("/Users")
async def list_users(request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    q = request.query_params
    return _answer(scim.list_users(db, provider, q.get("filter"), _int(q.get("startIndex"), "startIndex"),
                                   _int(q.get("count"), "count"), _base(request)))


@scim_router.post("/Users")
async def create_user(request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.create_user(db, provider, await _body(request), _base(request)), 201)


@scim_router.get("/Users/{user_id}")
async def get_user(user_id: str, request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    person, link = scim.managed_person(db, provider, user_id)
    return _answer(scim.user_resource(db, person, link, _base(request)))


@scim_router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.replace_user(db, provider, user_id, await _body(request), _base(request)))


@scim_router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.patch_user(db, provider, user_id, await _body(request), _base(request)))


@scim_router.delete("/Users/{user_id}")
async def delete_user(user_id: str, provider: str = Provider, db: Session = Depends(get_db)):
    scim.delete_user(db, provider, user_id)
    return Response(status_code=204)


# -- groups -----------------------------------------------------------------------------------------

@scim_router.get("/Groups")
async def list_groups(request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    q = request.query_params
    return _answer(scim.list_groups(db, provider, q.get("filter"), _int(q.get("startIndex"), "startIndex"),
                                    _int(q.get("count"), "count"), _base(request), q.get("excludedAttributes")))


@scim_router.post("/Groups")
async def create_group(request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.create_group(db, provider, await _body(request), _base(request)), 201)


@scim_router.get("/Groups/{group_id}")
async def get_group(group_id: str, request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.group_resource(db, scim.managed_group(db, provider, group_id), _base(request)))


@scim_router.put("/Groups/{group_id}")
async def replace_group(group_id: str, request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.replace_group(db, provider, group_id, await _body(request), _base(request)))


@scim_router.patch("/Groups/{group_id}")
async def patch_group(group_id: str, request: Request, provider: str = Provider, db: Session = Depends(get_db)):
    return _answer(scim.patch_group(db, provider, group_id, await _body(request), _base(request)))


@scim_router.delete("/Groups/{group_id}")
async def delete_group(group_id: str, provider: str = Provider, db: Session = Depends(get_db)):
    scim.delete_group(db, provider, group_id)
    return Response(status_code=204)
