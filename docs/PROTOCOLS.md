# Educational Framing & Stop-and-Wait ARQ Protocols

## 1. Educational Frame Format (`protocols/framing.py`)

> **Disclaimer:** This is an educational simulation frame format — not Ethernet, HDLC, or TCP.

Header layout (24 bits, MSB-first / big-endian):
- Bits `0..3` (4 bits): `version` (`0001` = v1)
- Bits `4..5` (2 bits): `frame_type` (`00` = DATA, `01` = ACK)
- Bit `6` (1 bit): `seq_num` (`0` or `1` alternating bit)
- Bit `7` (1 bit): `reserved` (`0`)
- Bits `8..23` (16 bits): `payload_length` (0..8,192 bits)
- Bits `24..24+L-1`: `payload`

**Protection Coverage & Bounded Parsing:** The entire header + payload is encoded by the configured `ErrorControlAlgorithm` (e.g., CRC-16/IBM-3740 or SECDED) so header corruption is exposed to the channel. `parse_frame_body()` enforces strict maximum length (`MAX_FRAME_PAYLOAD_BITS = 8192`) and rejects mismatched versions, reserved bits, or truncated lengths without unbounded allocation.

## 2. Discrete-Event Simulation Engine (`simulation/event_engine.py`)

- Uses a deterministic virtual clock (`heapq`) ordered by `(time_s, monotonic_seq_id)`.
- Never calls `time.sleep()`.
- Supports event cancellation (cancelling pending timeout timers when expected valid ACKs arrive) and enforces `max_events` and `max_sim_duration_s` safety limits.
- Keeps simulated link elapsed time completely separate from Python wall-clock execution time.

## 3. Stop-and-Wait ARQ State Machine (`protocols/stop_and_wait.py`)

```mermaid
stateDiagram-v2
    [*] --> Ready: seq=0
    Ready --> WaitACK: Send DATA(seq), start timer
    WaitACK --> Ready: Valid ACK(seq) -> cancel timer, seq^=1
    WaitACK --> WaitACK: Timeout & retries < max -> Retransmit DATA(seq)
    WaitACK --> WaitACK: Corrupted / Wrong-Seq / Late ACK -> Ignore
    WaitACK --> [*]: Retry exhaustion stops stream until resynchronization
```

**Receiver Rules (Isolated):**
- Corrupted/uncorrectable DATA frame $\to$ drop silently (no ACK).
- Valid DATA with `seq == expected_rx_seq` $\to$ deliver payload to application, flip `expected_rx_seq ^= 1`, send protected `ACK(seq)`.
- Valid duplicate DATA with `seq != expected_rx_seq` $\to$ suppress duplicate application delivery, re-transmit `ACK(seq)`.

**Documented Channel Assumptions:**
- Assumes FIFO link ordering and bounded packet lifetime relative to timeout.
- Alternating 1-bit sequence numbers do **not** solve arbitrary unbounded packet reordering or delayed duplicates from earlier epochs.

## 4. Reliability Strategy Comparison (`protocols/protocol_metrics.py`)

Evaluates four strategies under identical forward/feedback channels, link rate, propagation delay, and retry limits:
- **Strategy A:** Open-loop CRC detection only (no ARQ).
- **Strategy B:** CRC + Stop-and-Wait ARQ.
- **Strategy C:** Open-loop SECDED FEC only (no ARQ).
- **Strategy D:** Hybrid SECDED + Stop-and-Wait ARQ (local 1-bit correction + retry on double-bit/erasure).

Goodput is computed strictly as:
$$\text{Goodput} = \frac{\text{Correctly Delivered Unique Application Payload Bits}}{\text{Simulated Elapsed Time (s)}}$$
