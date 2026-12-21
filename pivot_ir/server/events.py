"""Thread-safe/async per-case SSE event broker with bounded replay and lag signaling."""

from __future__ import annotations

import asyncio
import threading
from collections import deque
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

from pivot_ir.core.models import StrictModel, UtcDateTime, utc_now

_REPLAY_MAXLEN: Final[int] = 200
_SUBSCRIBER_QUEUE_MAX: Final[int] = 512


class SSEEventEnvelope(StrictModel):
    """Structured Server-Sent Event payload with monotonic replay ID."""

    id: int
    event: str
    case_id: str
    timestamp_utc: UtcDateTime
    data: dict[str, Any]

    def format_sse(self) -> str:
        """Serialize as wire-format SSE frame (`id:`, `event:`, `data:`)."""
        return (
            f"id: {self.id}\n"
            f"event: {self.event}\n"
            f"data: {self.model_dump_json()}\n\n"
        )


@dataclass(slots=True)
class _Subscriber:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[SSEEventEnvelope]


def _enqueue_nonblocking(
    queue: asyncio.Queue[SSEEventEnvelope],
    envelope: SSEEventEnvelope,
) -> None:
    try:
        queue.put_nowait(envelope)
    except asyncio.QueueFull:
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
        lag_notice = SSEEventEnvelope(
            id=envelope.id,
            event="lagged",
            case_id=envelope.case_id,
            timestamp_utc=utc_now(),
            data={"dropped_before_id": envelope.id},
        )
        try:
            queue.put_nowait(lag_notice)
        except asyncio.QueueFull:
            pass


class CaseEventBroker:
    """In-memory pub/sub broker bridging worker threads to per-case SSE subscribers."""

    def __init__(
        self,
        *,
        replay_maxlen: int = _REPLAY_MAXLEN,
        queue_maxsize: int = _SUBSCRIBER_QUEUE_MAX,
    ) -> None:
        self._lock = threading.Lock()
        self._replay_maxlen = max(10, replay_maxlen)
        self._queue_maxsize = max(16, queue_maxsize)
        self._next_id = 1
        self._history: dict[str, deque[SSEEventEnvelope]] = {}
        self._subscribers: dict[str, list[_Subscriber]] = {}

    def publish(self, case_id: str, event: str, data: Mapping[str, Any]) -> SSEEventEnvelope:
        """Publish an event to `case_id` history and dispatch non-blockingly to subscribers."""
        with self._lock:
            event_id = self._next_id
            self._next_id += 1
            envelope = SSEEventEnvelope(
                id=event_id,
                event=event,
                case_id=case_id,
                timestamp_utc=utc_now(),
                data=dict(data),
            )
            ring = self._history.setdefault(case_id, deque(maxlen=self._replay_maxlen))
            ring.append(envelope)
            subs = list(self._subscribers.get(case_id, ()))

        for sub in subs:
            try:
                if not sub.loop.is_closed():
                    sub.loop.call_soon_threadsafe(_enqueue_nonblocking, sub.queue, envelope)
            except RuntimeError:
                continue
        return envelope

    async def subscribe(
        self,
        case_id: str,
        *,
        last_event_id: int | None = None,
    ) -> AsyncIterator[SSEEventEnvelope]:
        """Yield missed replay events (if `last_event_id` set) followed by live events."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[SSEEventEnvelope] = asyncio.Queue(maxsize=self._queue_maxsize)
        sub = _Subscriber(loop=loop, queue=queue)

        replay: list[SSEEventEnvelope] = []
        with self._lock:
            if last_event_id is not None:
                ring = self._history.get(case_id)
                if ring:
                    replay = [env for env in ring if env.id > last_event_id]
            self._subscribers.setdefault(case_id, []).append(sub)

        try:
            for env in replay:
                yield env
            while True:
                item = await queue.get()
                yield item
        finally:
            with self._lock:
                subs = self._subscribers.get(case_id)
                if subs and sub in subs:
                    subs.remove(sub)
                    if not subs:
                        self._subscribers.pop(case_id, None)
