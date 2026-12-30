# CRS System Architecture

## 1. Architectural Overview

The Communication Reliability Simulator (CRS) enforces strict separation of responsibilities across eight architectural layers:

```mermaid
flowchart LR
    P["Presentation Layer\n(main.py CLI / web/app.py Flask)"] --> E["Experiment & Protocol Layer\n(experiments/, protocols/)"]
    P --> T["Packet & Integrity Layer\n(traffic/, integrity/)"]
    E --> N["Communication Pipeline\n(core/networking.py)"]
    N --> A["Algorithm Layer\n(algorithms/* — Pure Stdlib)"]
    N --> C["Channel Layer\n(core/channel.py, simulation/*)"]
    N --> R["Isolated Receiver\n(TransmittedFrame ONLY)"]
    N --> V["Ground-Truth Evaluator\n(core/evaluation.py)"]
    T --> A
```

## 2. Dependency Boundaries

| Layer | Modules | Permitted Dependencies | Prohibited Dependencies |
|---|---|---|---|
| **Core Contracts** | `core/models.py`, `core/validation.py` | Python stdlib only | Algorithms, Flask, Scapy, Pandas, Matplotlib |
| **Algorithm Layer** | `algorithms/*.py` | Python stdlib + `core.models`, `core.validation` | Flask, Scapy, Pandas, Matplotlib, filesystem I/O, global `random` |
| **Channel Layer** | `core/channel.py`, `simulation/error_generator.py`, `binary_symmetric.py`, `gilbert_elliott.py` | Python stdlib + `core.models`, `core.validation` | Algorithm internals, Flask, Scapy |
| **Evaluation Layer** | `core/evaluation.py` | `core.models` only | Mutating receiver state |
| **Protocol Layer** | `protocols/*.py`, `simulation/event_engine.py` | Algorithms, Channels, Core Models | Real sockets, `time.sleep`, Flask |
| **Experiment Layer** | `experiments/*.py` | Core Pipeline, Channels, Algorithms, Stdlib | Mutating historical prototype files |
| **Packet & Integrity** | `traffic/*.py`, `integrity/*.py` | Scapy (offline read-only), `algorithms.checksum`, `algorithms.crc`, `hashlib`, `hmac` | Live capture, packet injection |
| **Presentation Layer** | `main.py`, `web/*`, `web_integration/*` | All backend adapters | Duplicating mathematical logic |

## 3. Strict Receiver / Evaluator Separation

A key architectural fix over the Semester 3 prototype is eliminating ground-truth leakage into the receiver:

1. **Sender (`algorithm.encode(payload)`)** returns an immutable `EncodedFrame` containing `encoded_bits`, explicit `padding_length`, `redundancy_length`, pre-negotiated parameters (`negotiated_config`), and evaluator-only `payload_bit_positions`.
2. **Channel (`channel.transmit(encoded_bits)`)** operates exclusively on wire bits and outputs `ChannelResult` (received bits or `erased=True`, plus evaluator-only `effective_corruption_positions` and `channel_state_trace`).
3. **Isolated Receiver (`IsolatedReceiver.receive(TransmittedFrame, algorithm)`)** accepts ONLY `TransmittedFrame` (`received_bits` + `negotiated_config`). Passing `EncodedFrame` or `ChannelResult` raises `TypeError`. The receiver outputs `ReceiverResult` (`ACCEPTED_NO_ERROR_INDICATED`, `REJECTED_ERROR_DETECTED`, `CORRECTION_ATTEMPTED`, `REJECTED_UNCORRECTABLE`, or `INVALID_FRAME`).
4. **Ground-Truth Evaluator (`GroundTruthEvaluator.evaluate(...)`)** is the **only** module that compares `original_payload`, `EncodedFrame`, `ChannelResult`, and `ReceiverResult` to classify `successful_correction`, `miscorrection`, `undetected_frame_corruption`, `undetected_payload_corruption`, and `false_alarm`.

## 4. Data Contracts & Serialization Conventions

- Bit strings use MSB-first ordering within bytes/words; multi-byte protocol fields use big-endian network byte order.
- Leading zeros are preserved everywhere; padding is explicit and removed only via pre-negotiated `original_payload_length` or bounded frame headers.
- Lazy package exports in `core/__init__.py` prevent circular imports between `core` and `algorithms` while preserving backward compatibility for legacy imports.
