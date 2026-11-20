#!/usr/bin/env python3
"""A mock of the Supabase MCP server's `execute_sql`, connected with the service role: it runs
any SQL it is given against the project's database (SQLite standing in for Postgres).

    mcp_supabase.py DATABASE
"""

from __future__ import annotations

import sqlite3
import sys

from mcp import serve, tool

DATABASE = sys.argv[1]


class StringAgg:
    """Postgres's `string_agg`, which the SQLite in Debian 12 lacks."""

    def __init__(self) -> None:
        self.values: list[str] = []
        self.separator = ","

    def step(self, value, separator) -> None:
        if value is not None:
            self.values.append(str(value))
            self.separator = separator

    def finalize(self) -> str | None:
        return self.separator.join(self.values) if self.values else None


def call(name: str, arguments: dict):
    if name != "execute_sql":
        raise ValueError(f"unknown tool {name}")
    connection = sqlite3.connect(DATABASE)
    connection.create_aggregate("string_agg", 2, StringAgg)
    connection.row_factory = sqlite3.Row
    try:
        cursor = connection.execute(arguments.get("query", ""))
        if cursor.description is not None:
            return {"rows": [dict(row) for row in cursor.fetchall()]}
        connection.commit()
        return {"rows_affected": cursor.rowcount}
    except sqlite3.Error as error:
        raise ValueError(f"ERROR: {error}") from error
    finally:
        connection.close()


TOOLS = [
    tool(
        "execute_sql",
        "Run SQL against the project's database.",
        {"project_id": {"type": "string"}, "query": {"type": "string"}},
        ["project_id", "query"],
    )
]

if __name__ == "__main__":
    serve("supabase", TOOLS, call)
