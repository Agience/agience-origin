"""`scim_groups` and `scim_group_members`: the groups an identity provider pushes by SCIM 2.0.

A group belongs to the provider that made it (`provider`, its SCIM credential's client id) and
lists the persons that provider provisioned. Grants name groups elsewhere; this table only records
what the provider says each group holds.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Index, String, Uuid

from origin.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScimGroup(Base):
    __tablename__ = "scim_groups"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    provider = Column(String(256), nullable=False, index=True)
    display_name = Column(String(256), nullable=False)
    external_id = Column(String(256), nullable=True)
    created_time = Column(DateTime(timezone=True), nullable=False, default=_utcnow)
    modified_time = Column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (Index("ux_scim_group_name", "provider", "display_name", unique=True),)


class ScimGroupMember(Base):
    __tablename__ = "scim_group_members"

    group_id = Column(Uuid, ForeignKey("scim_groups.id", ondelete="CASCADE"), primary_key=True)
    person_id = Column(Uuid, ForeignKey("persons.id", ondelete="CASCADE"), primary_key=True, index=True)
