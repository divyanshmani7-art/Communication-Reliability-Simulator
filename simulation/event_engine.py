"""Deterministic Discrete-Event Simulation (DES) Engine for CRS.

Design (CRS Specification Section 27):
- Simulated time is strictly virtual and deterministic (NEVER uses `time.sleep`).
- Priority queue (`heapq`) ordered by `(time_s, seq_id)` guaranteeing stable,
  deterministic tie-breaking for simultaneous events.
- Supports explicit event cancellation (e.g., cancelling retransmission timers
  upon valid ACK arrival).
- Enforces configurable `max_events` and `max_sim_duration_s` safety limits.
- Keeps simulated elapsed time completely separate from wall-clock Python runtime.
"""

from __future__ import annotations

import heapq
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set


class EventType(str, Enum):
    """Canonical communication protocol simulation event types."""

    FRAME_TX_START = "FRAME_TX_START"
    FRAME_TX_COMPLETE = "FRAME_TX_COMPLETE"
    FRAME_ARRIVAL = "FRAME_ARRIVAL"
    ACK_TX_START = "ACK_TX_START"
    ACK_ARRIVAL = "ACK_ARRIVAL"
    TIMEOUT = "TIMEOUT"
    RETRY = "RETRY"
    DELIVERY = "DELIVERY"


@dataclass(order=True)
class SimEvent:
    """Ordered event entry in the discrete-event priority queue."""

    time_s: float
    seq_id: int
    event_type: EventType = field(compare=False)
    data: Dict[str, Any] = field(default_factory=dict, compare=False)
    handler: Optional[Callable[["SimEvent"], None]] = field(default=None, compare=False)
    cancelled: bool = field(default=False, compare=False)


class DiscreteEventEngine:
    """Deterministic virtual-clock event scheduler."""

    def __init__(
        self,
        *,
        max_events: int = 100_000,
        max_sim_duration_s: float = 3600.0,
    ):
        self.max_events = max_events
        self.max_sim_duration_s = max_sim_duration_s
        self._queue: List[SimEvent] = []
        self._next_seq_id: int = 0
        self._cancelled_ids: Set[int] = set()
        self.current_time_s: float = 0.0
        self.processed_events: int = 0
        self.event_log: List[Dict[str, Any]] = []
        self.wall_time_s: float = 0.0
        self.stopped_by_limit: Optional[str] = None

    def schedule(
        self,
        delay_s: float,
        event_type: EventType,
        handler: Callable[[SimEvent], None],
        data: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Schedule an event at `current_time_s + delay_s`. Returns its `seq_id`."""
        if delay_s < 0.0:
            raise ValueError(f"Event delay must be non-negative, got {delay_s}.")
        event_time = self.current_time_s + delay_s
        seq_id = self._next_seq_id
        self._next_seq_id += 1
        evt = SimEvent(
            time_s=event_time,
            seq_id=seq_id,
            event_type=event_type,
            data=dict(data or {}),
            handler=handler,
        )
        heapq.heappush(self._queue, evt)
        return seq_id

    def cancel(self, seq_id: Optional[int]) -> None:
        """Mark a previously scheduled event ID as cancelled."""
        if seq_id is not None:
            self._cancelled_ids.add(seq_id)

    def record(self, event_type: EventType, data: Optional[Dict[str, Any]] = None) -> None:
        """Record an instantaneous observation at `current_time_s` in the timeline."""
        self.event_log.append(
            {
                "time_s": round(self.current_time_s, 9),
                "event_type": event_type.value,
                "data": dict(data or {}),
            }
        )

    def run(self) -> Dict[str, Any]:
        """Execute scheduled events in deterministic chronological order until exhausted or bounded."""
        wall_start = time.perf_counter()
        self.stopped_by_limit = None

        while self._queue:
            evt = heapq.heappop(self._queue)
            if evt.seq_id in self._cancelled_ids or evt.cancelled:
                continue
            if evt.time_s > self.max_sim_duration_s:
                self.stopped_by_limit = f"max_sim_duration_s ({self.max_sim_duration_s}s) exceeded"
                break
            if self.processed_events >= self.max_events:
                self.stopped_by_limit = f"max_events ({self.max_events}) reached"
                break

            self.current_time_s = evt.time_s
            self.processed_events += 1
            self.event_log.append(
                {
                    "time_s": round(evt.time_s, 9),
                    "seq_id": evt.seq_id,
                    "event_type": evt.event_type.value,
                    "data": dict(evt.data),
                }
            )
            if evt.handler is not None:
                evt.handler(evt)

        self.wall_time_s = time.perf_counter() - wall_start
        return {
            "simulated_duration_s": self.current_time_s,
            "processed_events": self.processed_events,
            "wall_time_s": self.wall_time_s,
            "stopped_by_limit": self.stopped_by_limit,
        }
