"""`Reach.reaches_many` answers a page of members as `reaches` answers each one, and reads the
subject's grants once and the page's incoming edges in one read (B-3585)."""
from __future__ import annotations

from collections import Counter

from origin.services.authority_reach import Grant, MemoryReplica, Reach

S = "subject"


def _grant(gid, resource, effect="allow"):
    return Grant(id=gid, grantee_id=S, grantee_type="user", resource_id=resource,
                 actions=frozenset({"read"}), effect=effect)


def _world() -> MemoryReplica:
    r = MemoryReplica()
    for src, dst, origin, prop in [
            ("R", "C", True, None), ("R", "C2", True, None), ("R", "X", True, None),
            ("C", "a", True, None), ("C", "b", True, None), ("C", "c", True, None),
            ("C", "d", True, None), ("X", "d", False, None),
            ("C2", "e", True, None), ("C", "g", True, None),
            ("C", "h", True, ["update"])]:
        r.edges[(src, dst)] = {"origin": origin, "propagate": prop}
    r.nodes["R"] = {"created_by": S}
    r.nodes["f"] = {"created_by": S, "member": True}       # its creation edge is gone
    for g in [_grant("g-r", "R"), _grant("g-c", "C"), _grant("g-x", "X"), _grant("g-f", "f"),
              _grant("d-c2", "C2", "deny"), _grant("d-g", "g", "deny")]:
        r.grants[g.id] = g
    return r


class _Counting:
    """The replica, counting each read; `batched` offers `parents_many` as `SqlReplica` does."""

    def __init__(self, replica, batched: bool) -> None:
        self.r, self.reads, self._batched = replica, Counter(), batched

    def __getattr__(self, name):
        if name == "parents_many" and not self._batched:
            raise AttributeError(name)
        if name == "parents_many":
            return self._parents_many
        inner = getattr(self.r, name)

        def read(*a, **k):
            self.reads[name] += 1
            return inner(*a, **k)
        return read

    def _parents_many(self, ids):
        self.reads["parents_many"] += 1
        out = {}
        for i in ids:
            origin = {s for s, _ in self.r.origin_parents(i)}
            edges = [(s, m, s in origin) for s, m in self.r.parents(i)]
            if edges:
                out[i] = edges
        return out


PAGE = ["a", "b", "c", "d", "e", "f", "g", "h", "zz", "C", "R"]
EXPECTED = {"a": True, "b": True, "c": True, "d": True, "e": False, "f": False, "g": False,
            "h": False, "zz": False, "C": True, "R": True}


def test_a_page_is_answered_as_each_member_is():
    world = _world()
    one_by_one = {i: Reach(world).reaches(S, i, "read") for i in PAGE}
    assert one_by_one == EXPECTED
    for batched in (True, False):
        assert Reach(_Counting(world, batched)).reaches_many(S, PAGE, "read") == EXPECTED


def test_a_page_reads_the_grants_once_and_its_edges_in_one_read():
    view = _Counting(_world(), batched=True)
    Reach(view).reaches_many(S, PAGE, "read")
    assert view.reads["grants_held_by"] == 1
    assert view.reads["parents_many"] == 1
    # Only the ancestors above the page (R, C, C2, X) are read one by one, each once.
    assert view.reads["parents"] <= 4 and view.reads["origin_parents"] <= 4


def test_without_a_batched_read_each_node_is_still_read_once():
    view = _Counting(_world(), batched=False)
    Reach(view).reaches_many(S, PAGE, "read")
    assert view.reads["grants_held_by"] == 1
    distinct = len(set(PAGE) | {"R", "C", "C2", "X"})
    assert view.reads["parents"] <= distinct and view.reads["origin_parents"] <= distinct
