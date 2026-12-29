#!/usr/bin/env python3
"""Run one Strix scan with a private coordinator control socket.

The bridge normally launches Strix headlessly. This driver keeps the public CLI
contract but passes a coordinator into ``run_strix_scan`` so Orbitscale can use the
same live steering and action-approval facilities as Strix's native TUI/viewer.
The socket lives in the private task directory and is never exposed to tenants.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


CONTROL_SOCKET_ENV = "STRIX_ORBITSCALE_CONTROL_SOCKET"
ARGS_FILE_ENV = "STRIX_ORBITSCALE_ARGS_FILE"
APPROVAL_FILE = "approvals.json"
APPROVAL_EVENTS = "action_approvals.jsonl"


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))


class ControlState:
    def __init__(self, socket_path: Path) -> None:
        self.socket_path = socket_path
        self.state_dir = socket_path.parent / ".state"
        self.approval_path = self.state_dir / APPROVAL_FILE
        self.events_path = self.state_dir / APPROVAL_EVENTS
        self.history: list[dict[str, Any]] = []
        self.coordinator: Any = None
        with contextlib.suppress(OSError, json.JSONDecodeError, TypeError):
            previous = json.loads(self.approval_path.read_text(encoding="utf-8"))
            if isinstance(previous, dict) and isinstance(previous.get("history"), list):
                self.history = [item for item in previous["history"] if isinstance(item, dict)]

    def write(self, payload: dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.approval_path.with_suffix(".json.tmp")
        tmp.write_text(f"{_json(payload)}\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.approval_path)

    def snapshot(self) -> dict[str, Any]:
        guard = getattr(self.coordinator, "action_approvals", None) if self.coordinator else None
        if guard is None:
            return {
                "pending": [],
                "can_decide": False,
                "on_timeout": "block",
                "history": list(self.history),
            }
        settings = guard.settings
        return {
            "pending": guard.pending(),
            "can_decide": True,
            "on_timeout": getattr(settings, "on_timeout", "block"),
            "timeout_seconds": getattr(settings, "timeout_seconds", 300),
            "history": list(self.history),
        }

    def capture_approval(self, event: dict[str, Any]) -> None:
        event_type = str(event.get("type") or "")
        if event_type not in {"requested", "resolved", "blocked"}:
            return
        category = str(event.get("category") or "").replace("_", " ")
        content = ""
        if event_type == "requested":
            content = f"Waiting for approval: {event.get('summary', '')} ({category})"
        elif event_type == "blocked":
            content = f"Blocked automatically ({category})" if category else "Blocked automatically"
        elif event_type == "resolved":
            decision = event.get("decision")
            if decision in {"approved", "denied"}:
                action = "Approved" if decision == "approved" else "Denied"
                who = "Orbitscale" if event.get("decided_by") == "orbitscale" else "a person"
                content = f"{action} by {who}"
            elif decision == "timed_out":
                guard = getattr(self.coordinator, "action_approvals", None)
                action = "Allowed" if guard and guard.settings.on_timeout == "allow" else "Blocked"
                content = f"{action}: no answer before the timeout"
            else:
                content = "Blocked: agent or scan stopped"
        if not content:
            return
        history = {
            "agent_id": str(event.get("agent_id") or ""),
            "content": content,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        if event.get("summary"):
            history["summary"] = str(event["summary"])
        self.history.append(history)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self.events_path.open("a", encoding="utf-8") as stream:
            stream.write(f"{_json(event)}\n")
        os.chmod(self.events_path, 0o600)
        self.write(self.snapshot())


def _required_string(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value.strip()


async def _dispatch(state: ControlState, payload: dict[str, Any]) -> dict[str, Any]:
    operation = str(payload.get("op") or "").strip().lower()
    coordinator = state.coordinator
    if coordinator is None:
        raise RuntimeError("coordinator is not ready")

    if operation == "steer":
        agent_id = _required_string(payload, "agent_id")
        message = _required_string(payload, "message")
        delivered = bool(
            await coordinator.send(
                agent_id,
                {"from": "user", "content": message, "type": "instruction"},
            )
        )
        return {"ok": delivered, "delivered": delivered, "error": "" if delivered else "not_delivered"}

    if operation == "approvals":
        return {"ok": True, **state.snapshot()}

    if operation == "approval_decide":
        approval_id = _required_string(payload, "approval_id")
        approved = payload.get("approved")
        if not isinstance(approved, bool):
            raise ValueError("approved must be a boolean")
        guard = getattr(coordinator, "action_approvals", None)
        accepted = bool(guard and guard.resolve(approval_id, approved, decided_by="orbitscale"))
        state.write(state.snapshot())
        return {
            "ok": accepted,
            "accepted": accepted,
            "error": "" if accepted else "approval_already_settled_or_unknown",
        }

    raise ValueError("unsupported control operation")


async def _serve(state: ControlState) -> None:
    with contextlib.suppress(FileNotFoundError):
        state.socket_path.unlink()
    server = await asyncio.start_unix_server(
        _handle_client(state),
        path=str(state.socket_path),
    )
    os.chmod(state.socket_path, 0o600)
    try:
        async with server:
            await server.serve_forever()
    finally:
        with contextlib.suppress(FileNotFoundError):
            state.socket_path.unlink()


def _handle_client(state: ControlState):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=10)
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise TypeError("control request must be a JSON object")
            response = await _dispatch(state, payload)
        except Exception as exc:  # noqa: BLE001 - returned as a safe structured error
            response = {"ok": False, "error": str(exc)}
        try:
            writer.write((_json(response) + "\n").encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    return handle


async def _run(args: Any, state: ControlState) -> int | None:
    from strix.core.agents import AgentCoordinator
    import strix.interface.cli as cli_module
    from strix.core.runner import run_strix_scan as upstream_run
    from strix.report.state import get_global_report_state

    coordinator = AgentCoordinator()
    state.coordinator = coordinator
    state.write(state.snapshot())
    server_task = asyncio.create_task(_serve(state))
    await asyncio.sleep(0)

    async def run_with_control(**kwargs: Any) -> Any:
        kwargs["coordinator"] = coordinator
        kwargs["approval_event_sink"] = state.capture_approval
        return await upstream_run(**kwargs)

    cli_module.run_strix_scan = run_with_control
    try:
        await cli_module.run_cli(args)
    finally:
        state.write(state.snapshot())
        server_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await server_task

    from strix.interface.main import findings_fail_build

    report_state = get_global_report_state()
    if report_state and findings_fail_build(
        report_state.vulnerability_reports,
        getattr(args, "fail_on", None),
    ):
        return 2
    return None


def main() -> None:
    socket_raw = os.environ.get(CONTROL_SOCKET_ENV, "").strip()
    if not socket_raw:
        raise SystemExit(f"{CONTROL_SOCKET_ENV} is required")

    args_file = os.environ.get(ARGS_FILE_ENV, "").strip()
    if args_file:
        loaded = json.loads(Path(args_file).read_text(encoding="utf-8"))
        if not isinstance(loaded, list) or not all(isinstance(item, str) for item in loaded):
            raise SystemExit(f"{ARGS_FILE_ENV} must contain a JSON array of strings")
        sys.argv = ["strix", *loaded]
    else:
        sys.argv[0] = "strix"
    from strix.interface.cli_args import parse_arguments
    from strix.interface.main import _bootstrap_scan

    args = parse_arguments()
    _bootstrap_scan(args)
    state = ControlState(Path(socket_raw))
    status = asyncio.run(_run(args, state))
    if status is not None:
        raise SystemExit(status)


if __name__ == "__main__":
    main()
