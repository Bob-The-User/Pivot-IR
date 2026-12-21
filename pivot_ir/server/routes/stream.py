"""Real-time per-case SSE stream endpoint secured strictly by single-use case-scoped tickets."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, AsyncIterator
from typing import Final

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse

from pivot_ir.core.models import utc_now
from pivot_ir.server.dependencies import ServerState, get_state
from pivot_ir.server.events import SSEEventEnvelope

router = APIRouter(prefix="/api/v1/cases/{case_id}", tags=["stream"])

_HEARTBEAT_SECONDS: Final[float] = 15.0


@router.get("/stream")
async def stream_case_events(
    case_id: str,
    request: Request,
    ticket: str | None = Query(default=None),
    last_event_id_header: str | None = Header(default=None, alias="Last-Event-ID"),
    state: ServerState = Depends(get_state),  # noqa: B008
) -> StreamingResponse:
    """Open an SSE stream authenticated ONLY via a single-use case-scoped `?ticket=`."""
    actor = state.auth.consume_sse_ticket(ticket, case_id)
    state.permissions.authorize(actor, "stream:subscribe", case_id=case_id)
    entry = state.pool.get_entry(case_id)

    parsed_last_id: int | None = None
    if last_event_id_header:
        try:
            parsed_last_id = int(last_event_id_header.strip())
        except ValueError:
            parsed_last_id = None

    async def _event_gen() -> AsyncIterator[str]:
        connected = SSEEventEnvelope(
            id=0,
            event="connected",
            case_id=entry.case_id,
            timestamp_utc=utc_now(),
            data={"case_id": entry.case_id, "actor_id": actor.actor_id},
        )
        yield connected.format_sse()

        sub_gen = state.broker.subscribe(entry.case_id, last_event_id=parsed_last_id)
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    envelope = await asyncio.wait_for(
                        sub_gen.__anext__(),
                        timeout=_HEARTBEAT_SECONDS,
                    )
                except TimeoutError:
                    yield ": heartbeat\n\n"
                    continue
                except StopAsyncIteration:
                    break
                yield envelope.format_sse()
        except asyncio.CancelledError:
            return
        finally:
            if isinstance(sub_gen, AsyncGenerator):
                await sub_gen.aclose()

    return StreamingResponse(
        _event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
