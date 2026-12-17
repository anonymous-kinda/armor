"""
A fake Tenable.sc at the pyTenable boundary (``tenable.sc.TenableSC``).

The real ``TenableService`` runs unmodified on top of it: its query filters,
paging, totalRecords reconciliation and parsing are all exercised. The fake
behaves like Security Center in the one respect these scenarios need: a
``repository`` filter takes a list of ``{'id': n}`` and answers with the
findings of those repositories, and a repository id it does not know is refused.
A repository can be made *silent* (it answers, with zero findings), which is how
a remote repository that stopped syncing looks.
"""
from __future__ import annotations

from typing import Any, Dict, List, Set


class FakeTenableError(Exception):
    pass


class FakeSecurityCenter:
    """Shared state: the findings, the known repositories, which ones are silent."""

    def __init__(self, rows_by_repo: Dict[str, List[Dict[str, Any]]], silent: Set[str] = frozenset()):
        self.rows_by_repo = rows_by_repo
        self.silent = set(silent)
        self.requests: List[List[str]] = []   # repository ids asked for, per request

    def client(self, *_args, **_kwargs):
        return _Client(self)


class _Analysis:
    def __init__(self, sc: FakeSecurityCenter):
        self._sc = sc

    def vulns(self, *filters, tool=None, sourceType=None, json_result=False, offset=0, limit=3000, **_):
        wanted: List[str] = []
        for name, op, value in filters:
            if name == "repository":
                wanted = [str(item["id"]) for item in value]
        self._sc.requests.append(wanted)
        for repo in wanted:
            if repo not in self._sc.rows_by_repo:
                raise FakeTenableError(f"HTTP 400: repository {repo!r} is not a repository id")
        rows: List[Dict[str, Any]] = []
        for repo in wanted:
            if repo not in self._sc.silent:
                rows.extend(self._sc.rows_by_repo[repo])
        return {"results": rows[offset:offset + limit], "totalRecords": str(len(rows))}


class _Client:
    def __init__(self, sc: FakeSecurityCenter):
        self.analysis = _Analysis(sc)

    def logout(self):
        pass
