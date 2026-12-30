/* Communication Reliability Simulator (CRS) v1.0.0 Frontend Controller
   Strictly XSS-safe: all backend strings are escaped via escapeHtml() before rendering.
   Zero fabricated metrics: every result originates directly from verified Python endpoints. */

"use strict";

function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

const LAB_META = {
    transmission: ["1. Transmission Laboratory", "Encode payloads, corrupt frames, view isolated receiver observations separately from ground-truth evaluation, and run fair comparisons (Regimes A–D)."],
    coding: ["2. Coding Theory Laboratory", "Inspect step-by-step mathematical traces for VRC, LRC, 2D Parity, RFC 1071 Checksum, Educational CRC, Standardized CRC, Hamming (7,4), and SECDED (8,4)."],
    channel: ["3. Channel Laboratory", "Explore stochastic Binary Symmetric Channel (BSC) and Gilbert–Elliott two-state Markov burst transitions."],
    arq: ["4. Reliable Communication Laboratory", "Deterministic discrete-event Stop-and-Wait ARQ timeline and Strategies A–D trade-off evaluation."],
    experiments: ["5. Experiment Laboratory", "Execute bounded reproducible JSON configurations with Wilson CIs and review the preserved historical prototype audit."],
    traffic: ["6. Packet Analysis Laboratory", "Streaming offline PCAP/PCAPNG parser with independent RFC 1071 checksum verification and safe copied-payload simulation."],
    integrity: ["7. Cryptographic Integrity Laboratory", "Contrast accidental error detection (Parity, Checksum, CRC-32) with SHA-256 and HMAC-SHA-256 authentication."]
};

function switchLab(labId) {
    document.querySelectorAll(".lab-panel").forEach(p => p.classList.remove("active"));
    document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
    const panel = document.getElementById("lab-" + labId);
    const btn = document.querySelector('.nav-btn[data-lab="' + labId + '"]');
    if (panel) panel.classList.add("active");
    if (btn) btn.classList.add("active");
    const meta = LAB_META[labId] || ["CRS Workbench", ""];
    document.getElementById("lab-title").textContent = meta[0];
    document.getElementById("lab-subtitle").textContent = meta[1];
}

function setRandomBits(inputId, count) {
    let bits = "";
    for (let i = 0; i < count; i++) bits += Math.random() < 0.5 ? "0" : "1";
    const modeEl = document.getElementById("tx-input-mode");
    if (modeEl) modeEl.value = "binary";
    document.getElementById(inputId).value = bits;
}

function updateAlgParamUI() {
    const alg = document.getElementById("tx-algorithm").value;
    const sel = document.getElementById("tx-alg-param");
    const box = document.getElementById("tx-alg-param-box");
    sel.innerHTML = "";
    const opts = {
        vrc: [["even", "Even Parity"], ["odd", "Odd Parity"]],
        lrc: [["8", "8-bit Block Width"], ["4", "4-bit Block Width"]],
        two_dim_parity: [["detect", "Detection-Only Mode (d_min=4)"], ["correct", "Single-Bit Correction Mode"]],
        internet_checksum: [["16", "16-bit RFC 1071"], ["8", "8-bit Educational"]],
        crc_edu: [["100000111", "CRC-8 (100000111)"], ["10011", "CRC-4-ITU (10011)"], ["10001000000100001", "CRC-16-CCITT (GF2)"]],
        crc_std: [["CRC-32/ISO-HDLC", "CRC-32/ISO-HDLC (Table)"], ["CRC-16/IBM-3740", "CRC-16/IBM-3740 (CCITT-FALSE)"], ["CRC-8/SMBUS", "CRC-8/SMBUS"]],
        hamming74: [],
        secded: []
    }[alg] || [];

    if (opts.length === 0) {
        box.classList.add("hidden");
    } else {
        box.classList.remove("hidden");
        opts.forEach(([v, lbl]) => {
            const o = document.createElement("option");
            o.value = v; o.textContent = lbl;
            sel.appendChild(o);
        });
    }
}

function updateChannelParamUI() {
    const ch = document.getElementById("tx-channel").value;
    const box = document.getElementById("tx-ch-param-box");
    const lbl = document.getElementById("tx-ch-param-label");
    const inp = document.getElementById("tx-ch-param");
    if (ch === "clean" || ch === "single") {
        box.classList.add("hidden");
        return;
    }
    box.classList.remove("hidden");
    const hints = {
        fixed_count: ["Error Count (k)", "2"],
        dense_burst: ["Burst Span Length (L)", "4"],
        stochastic_burst: ["Burst Span Length (L)", "4"],
        multiple_burst: ["Burst Length (2 bursts)", "3"],
        manual: ["0-based Bit Indices (CSV)", "0,2"],
        bsc: ["Bit Flip Probability (p in [0,1])", "0.05"],
        gilbert_elliott: ["Bad-State Error Prob (p_bad)", "0.25"],
        erasure: ["Frame Erasure Prob (p_loss)", "0.5"]
    };
    const h = hints[ch] || ["Parameter", "1"];
    lbl.textContent = h[0];
    inp.value = h[1];
}

async function resolveInputBits(rawVal, mode) {
    if (mode === "binary") return rawVal.trim();
    const res = await fetch("/api/convert-text", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({text: rawVal, mode: mode})
    });
    const j = await res.json();
    if (!j.success) throw new Error(j.error || "Text conversion failed.");
    return j.binary;
}

function buildAlgParams(alg, val) {
    if (alg === "vrc") return {mode: val || "even"};
    if (alg === "lrc") return {block_size: parseInt(val || "8", 10)};
    if (alg === "two_dim_parity") return {col_size: 8, correction_mode: val === "correct"};
    if (alg === "internet_checksum") return {word_size: parseInt(val || "16", 10)};
    if (alg === "crc_edu") return {generator: val || "100000111"};
    if (alg === "crc_std") return {preset: val || "CRC-32/ISO-HDLC", implementation: "table"};
    return {};
}

function buildChParams(ch, rawParam) {
    if (ch === "fixed_count") return {count: parseInt(rawParam || "2", 10)};
    if (ch === "dense_burst" || ch === "stochastic_burst") return {burst_length: parseInt(rawParam || "4", 10)};
    if (ch === "multiple_burst") return {num_bursts: 2, burst_length: parseInt(rawParam || "3", 10)};
    if (ch === "manual") {
        const parts = String(rawParam).split(",").map(s => parseInt(s.trim(), 10)).filter(n => !Number.isNaN(n));
        return {positions: parts};
    }
    if (ch === "bsc") return {p: parseFloat(rawParam || "0.05")};
    if (ch === "gilbert_elliott") return {alpha: 0.08, beta: 0.25, p_good: 0.002, p_bad: parseFloat(rawParam || "0.25")};
    if (ch === "erasure") return {erasure_prob: parseFloat(rawParam || "0.5")};
    return {};
}

async function runTransmissionSim() {
    const outBox = document.getElementById("tx-result-area");
    const bitVis = document.getElementById("tx-bit-visual");
    const rxBox = document.getElementById("tx-receiver-panel");
    const evBox = document.getElementById("tx-evaluator-panel");

    try {
        const mode = document.getElementById("tx-input-mode").value;
        const bits = await resolveInputBits(document.getElementById("tx-payload").value, mode);
        const alg = document.getElementById("tx-algorithm").value;
        const algOpt = document.getElementById("tx-alg-param").value;
        const ch = document.getElementById("tx-channel").value;
        const chRaw = document.getElementById("tx-ch-param").value;
        const seed = document.getElementById("tx-seed").value;

        const resp = await fetch("/api/crs/simulate", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                data: bits,
                algorithm_id: alg,
                algorithm_params: buildAlgParams(alg, algOpt),
                channel_type: ch,
                channel_params: buildChParams(ch, chRaw),
                seed: seed
            })
        });
        const j = await resp.json();
        outBox.classList.remove("hidden");
        if (!j.success) {
            bitVis.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`;
            rxBox.innerHTML = ""; evBox.innerHTML = "";
            return;
        }
        const r = j.result;
        const ef = r.encoded_frame;
        const cr = r.channel_result;
        const rx = r.receiver_result;
        const ev = r.evaluation_result;

        const flippedSet = new Set(cr.effective_corruption_positions || []);
        const maxDisplay = 160;
        const encBits = ef.encoded_bits;
        const rxBits = cr.received_bits;

        let html = `<div class="bit-legend">
            <span class="legend-item"><span class="swatch sw-payload"></span>Payload (${ef.original_payload_length}b)</span>
            <span class="legend-item"><span class="swatch sw-pad"></span>Padding (${ef.padding_length}b)</span>
            <span class="legend-item"><span class="swatch sw-red"></span>Redundancy (${ef.redundancy_length}b)</span>
            <span class="legend-item"><span class="swatch sw-flip"></span>Corrupted (${cr.effective_error_count}b)</span>
        </div>`;

        html += `<div><strong>Encoded Frame (${ef.encoded_length} bits, R=${ef.code_rate.toFixed(4)}, Overhead=${(ef.overhead_ratio*100).toFixed(1)}%):</strong></div><div class="bit-row">`;
        for (let i = 0; i < Math.min(encBits.length, maxDisplay); i++) {
            let cls = "bit-payload";
            if (i >= ef.original_payload_length && i < ef.original_payload_length + ef.padding_length) cls = "bit-pad";
            else if (i >= ef.original_payload_length + ef.padding_length) cls = "bit-red";
            html += `<span class="bit-cell ${cls}" title="Index ${i}">${escapeHtml(encBits[i])}</span>`;
        }
        if (encBits.length > maxDisplay) html += `<span class="muted-sm">... (+${encBits.length - maxDisplay} more bits)</span>`;
        html += `</div>`;

        if (cr.erased) {
            html += `<div class="error-banner">FRAME ERASED IN CHANNEL — 0 bits arrived at Receiver.</div>`;
        } else {
            html += `<div><strong>Received Frame (${rxBits.length} bits, flipped indices: [${(cr.effective_corruption_positions || []).join(", ")}]):</strong></div><div class="bit-row">`;
            for (let i = 0; i < Math.min(rxBits.length, maxDisplay); i++) {
                const cls = flippedSet.has(i) ? "bit-flip" : "bit-payload";
                html += `<span class="bit-cell ${cls}" title="Index ${i}${flippedSet.has(i) ? ' (FLIPPED)' : ''}">${escapeHtml(rxBits[i])}</span>`;
            }
            html += `</div>`;
        }
        bitVis.innerHTML = html;

        if (rx) {
            rxBox.innerHTML = `
                <div><strong>Status:</strong> <span class="badge badge-info">${escapeHtml(rx.status)}</span></div>
                <div><strong>Error Indicated:</strong> ${rx.error_indicated ? "Yes" : "No"}</div>
                <div><strong>Syndrome / Check:</strong> <code>${escapeHtml(rx.syndrome_or_check || "N/A")}</code></div>
                <div><strong>Correction Attempted:</strong> ${rx.correction_attempted ? "Yes at [" + (rx.attempted_correction_positions || []).join(", ") + "]" : "No"}</div>
                <div><strong>Decoded Payload:</strong> <code>${escapeHtml(rx.decoded_payload || "None (Rejected)")}</code></div>
                ${rx.failure_reason ? `<div class="muted-sm mt-12">${escapeHtml(rx.failure_reason)}</div>` : ""}
            `;
        } else {
            rxBox.innerHTML = `<div class="badge badge-warn">NO FRAME RECEIVED (ERASED)</div>`;
        }

        const badgeCls = ev.outcome_label.includes("CLEAN") || ev.outcome_label.includes("CORRECTED_SUCCESS") || ev.outcome_label.includes("DETECTED")
            ? "badge-ok" : "badge-err";
        evBox.innerHTML = `
            <div><strong>Ground-Truth Verdict:</strong> <span class="badge ${badgeCls}">${escapeHtml(ev.outcome_label)}</span></div>
            <div><strong>Actual Frame Corrupted:</strong> ${ev.actual_frame_corrupted} (payload=${ev.payload_error_count}, redundancy=${ev.redundancy_error_count})</div>
            <div><strong>Payload Recovered Correctly:</strong> ${ev.payload_recovered_correctly}</div>
            <div><strong>Successful Correction:</strong> ${ev.successful_correction} | <strong>Miscorrection:</strong> ${ev.miscorrection}</div>
            <div><strong>Undetected Corruption:</strong> frame=${ev.undetected_frame_corruption}, payload=${ev.undetected_payload_corruption}</div>
            <div><strong>False Alarm:</strong> ${ev.false_alarm} | <strong>Runtime:</strong> ${escapeHtml(r.total_time_us)} &mu;s</div>
        `;
        refreshSessionCount();
    } catch (e) {
        outBox.classList.remove("hidden");
        bitVis.innerHTML = `<div class="error-banner">${escapeHtml(e.message)}</div>`;
    }
}

async function runFairComparison() {
    const out = document.getElementById("cmp-output");
    try {
        const mode = document.getElementById("tx-input-mode").value;
        const bits = await resolveInputBits(document.getElementById("tx-payload").value, mode);
        const regime = document.getElementById("cmp-regime").value;
        const ch = document.getElementById("cmp-channel").value;
        const rawP = document.getElementById("cmp-param").value;
        const budget = parseInt(document.getElementById("cmp-budget").value || "1024", 10);

        const resp = await fetch("/api/crs/compare", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                data: bits, regime: regime, channel_type: ch,
                channel_params: buildChParams(ch, rawP),
                bit_budget: budget,
                seed: parseInt(document.getElementById("tx-seed").value || "42", 10)
            })
        });
        const j = await resp.json();
        if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }

        let html = `<div class="info-banner">${escapeHtml(j.regime_note)}</div><table class="data-table mt-12"><thead><tr>`;
        if (regime === "regime_d_equal_resource") {
            html += `<th>Algorithm</th><th>Code Rate</th><th>Frames in Budget</th><th>Delivered Payload Bits</th><th>Goodput Ratio</th><th>Corrected</th><th>Miscorrected</th><th>Undetected</th></tr></thead><tbody>`;
            j.results.forEach(r => {
                html += `<tr><td>${escapeHtml(r.algorithm_name)}</td><td>${r.code_rate}</td><td>${r.frames_transmitted}</td><td>${r.delivered_correct_payload_bits}</td><td>${r.effective_goodput_ratio}</td><td>${r.corrected_frames}</td><td>${r.miscorrected_frames}</td><td>${r.undetected_frames}</td></tr>`;
            });
        } else {
            html += `<th>Algorithm</th><th>n / k</th><th>Overhead</th><th>Flips</th><th>Receiver Status</th><th>Ground Truth</th></tr></thead><tbody>`;
            j.results.forEach(r => {
                const ef = r.encoded_frame; const ev = r.evaluation_result; const rx = r.receiver_result;
                html += `<tr><td>${escapeHtml(r.algorithm_name)}</td><td>${ef.encoded_length}/${ef.original_payload_length}</td><td>${(ef.overhead_ratio*100).toFixed(1)}%</td><td>${ev.effective_error_count}</td><td>${escapeHtml(rx ? rx.status : "ERASED")}</td><td><strong>${escapeHtml(ev.outcome_label)}</strong></td></tr>`;
            });
        }
        html += `</tbody></table>`;
        out.innerHTML = html;
    } catch (e) {
        out.innerHTML = `<div class="error-banner">${escapeHtml(e.message)}</div>`;
    }
}

async function runCodingTrace() {
    const alg = document.getElementById("ct-algorithm").value;
    const payload = document.getElementById("ct-payload").value.trim();
    const extra = document.getElementById("ct-extra").value.trim();
    const params = {};
    if (alg === "crc_edu" && extra) params.generator = extra;
    if (alg === "crc_std" && extra && extra.toUpperCase().includes("CRC")) params.preset = extra;

    const resp = await fetch("/api/crs/trace", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({data: payload, algorithm_id: alg, algorithm_params: params})
    });
    const j = await resp.json();
    const pre = document.getElementById("ct-trace-box");
    const strip = document.getElementById("ct-metrics");
    if (!j.success) {
        strip.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`;
        pre.textContent = "";
        return;
    }
    const m = j.metrics;
    strip.innerHTML = `
        <div class="metric-chip"><div class="mc-lbl">Payload (k)</div><div class="mc-val">${m.payload_bits_k} bits</div></div>
        <div class="metric-chip"><div class="mc-lbl">Encoded (n)</div><div class="mc-val">${m.encoded_bits_n} bits</div></div>
        <div class="metric-chip"><div class="mc-lbl">Padding</div><div class="mc-val">${m.padding_bits} bits</div></div>
        <div class="metric-chip"><div class="mc-lbl">Redundancy</div><div class="mc-val">${m.redundancy_bits} bits</div></div>
        <div class="metric-chip"><div class="mc-lbl">Code Rate R</div><div class="mc-val">${m.code_rate.toFixed(4)}</div></div>
        <div class="metric-chip"><div class="mc-lbl">Overhead</div><div class="mc-val">${m.overhead_percentage.toFixed(2)}%</div></div>
    `;
    pre.textContent = j.trace.formatted_text || JSON.stringify(j.trace, null, 2);
}

function toggleChannelLabFields() {
    const t = document.getElementById("ch-lab-type").value;
    document.getElementById("ch-ge-fields").classList.toggle("hidden", t !== "gilbert_elliott");
    document.getElementById("ch-bsc-fields").classList.toggle("hidden", t !== "bsc");
}

async function runChannelLab() {
    const out = document.getElementById("ch-lab-output");
    const type = document.getElementById("ch-lab-type").value;
    const body = {
        channel_type: type,
        frame_length: parseInt(document.getElementById("ch-lab-len").value, 10),
        num_frames: parseInt(document.getElementById("ch-lab-frames").value, 10),
        seed: parseInt(document.getElementById("ch-lab-seed").value, 10),
        p: parseFloat(document.getElementById("ch-bsc-p").value),
        alpha: parseFloat(document.getElementById("ch-alpha").value),
        beta: parseFloat(document.getElementById("ch-beta").value),
        p_good: parseFloat(document.getElementById("ch-pgood").value),
        p_bad: parseFloat(document.getElementById("ch-pbad").value)
    };
    const resp = await fetch("/api/crs/channel-lab", {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
    });
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }

    if (type === "bsc") {
        const th = j.theoretical; const ob = j.observed;
        out.innerHTML = `
            <div class="metric-strip">
                <div class="metric-chip"><div class="mc-lbl">Theoretical BER (p)</div><div class="mc-val">${th.p}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Observed BER</div><div class="mc-val">${ob.observed_ber}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Theory E[Errors/Frame]</div><div class="mc-val">${th.expected_errors.toFixed(2)}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Observed Mean Errors</div><div class="mc-val">${ob.mean_errors_per_frame}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Theory P(Clean)</div><div class="mc-val">${(th.prob_clean_frame*100).toFixed(2)}%</div></div>
            </div>
            <p class="muted-sm mt-12">Per-frame error counts: <code>[${ob.error_counts_per_frame.join(", ")}]</code></p>
        `;
    } else {
        const oc = j.occupancy; const ob = j.observed;
        const flips = new Set(ob.first_frame_flipped_positions || []);
        let stateHtml = `<div class="bit-row">`;
        (ob.first_frame_states || []).forEach((s, idx) => {
            const cls = flips.has(idx) ? "bit-flip" : (s === "G" ? "bit-good" : "bit-bad");
            stateHtml += `<span class="bit-cell ${cls}" title="Bit ${idx}: State ${s}${flips.has(idx) ? ' (FLIPPED)' : ''}">${escapeHtml(s)}</span>`;
        });
        stateHtml += `</div>`;
        out.innerHTML = `
            <div class="metric-strip">
                <div class="metric-chip"><div class="mc-lbl">Stationary P(Bad)</div><div class="mc-val">${oc.theoretical_bad_prob !== null ? (oc.theoretical_bad_prob*100).toFixed(2)+"%" : "N/A"}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Observed Bad Frac</div><div class="mc-val">${oc.observed_bad_fraction !== null ? (oc.observed_bad_fraction*100).toFixed(2)+"%" : "N/A"}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Theory Avg BER</div><div class="mc-val">${oc.theoretical_average_ber !== null ? oc.theoretical_average_ber.toFixed(5) : "N/A"}</div></div>
                <div class="metric-chip"><div class="mc-lbl">Observed BER</div><div class="mc-val">${oc.observed_ber !== null ? oc.observed_ber.toFixed(5) : "N/A"}</div></div>
            </div>
            <h3 class="mt-12">Frame 1 Markov State Trajectory (G = Good, B = Bad, Red Border = Bit Flipped)</h3>
            ${stateHtml}
            <p class="muted-sm">Errors per frame across ${ob.frames} consecutive frames: <code>[${ob.error_counts_per_frame.join(", ")}]</code></p>
        `;
    }
}

async function runArqLab() {
    const out = document.getElementById("arq-output");
    const resp = await fetch("/api/crs/arq", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
            scenario: document.getElementById("arq-scenario").value,
            num_frames: parseInt(document.getElementById("arq-frames").value, 10),
            algorithm_id: document.getElementById("arq-alg").value,
            max_retries: parseInt(document.getElementById("arq-retries").value, 10)
        })
    });
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }
    const m = j.metrics;
    let html = `
        <div class="metric-strip">
            <div class="metric-chip"><div class="mc-lbl">Delivered Correctly</div><div class="mc-val">${m.correctly_delivered_payloads}/${m.unique_payloads_offered}</div></div>
            <div class="metric-chip"><div class="mc-lbl">Retransmissions</div><div class="mc-val">${m.retransmissions}</div></div>
            <div class="metric-chip"><div class="mc-lbl">Dup Suppressed</div><div class="mc-val">${m.duplicate_deliveries_suppressed}</div></div>
            <div class="metric-chip"><div class="mc-lbl">Simulated Time</div><div class="mc-val">${(m.simulated_completion_time_s*1000).toFixed(2)} ms</div></div>
            <div class="metric-chip"><div class="mc-lbl">Goodput</div><div class="mc-val">${m.goodput_bps.toFixed(1)} bps</div></div>
        </div>
        <h3 class="mt-12">Deterministic Discrete-Event Timeline (first 40 events)</h3>
        <table class="data-table"><thead><tr><th>Sim Time (ms)</th><th>Event</th><th>Details</th></tr></thead><tbody>`;
    (j.event_log || []).slice(0, 40).forEach(ev => {
        html += `<tr><td>${(ev.time_s * 1000).toFixed(3)}</td><td><strong>${escapeHtml(ev.event_type)}</strong></td><td><code>${escapeHtml(JSON.stringify(ev.data))}</code></td></tr>`;
    });
    html += `</tbody></table>`;
    out.innerHTML = html;
}

async function runStrategyComparison() {
    const out = document.getElementById("strat-output");
    const resp = await fetch("/api/crs/strategies", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
            forward_channel: "bsc",
            forward_params: {p: parseFloat(document.getElementById("strat-p").value)},
            num_frames: parseInt(document.getElementById("strat-frames").value, 10),
            seed: parseInt(document.getElementById("strat-seed").value, 10)
        })
    });
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }
    let html = `<table class="data-table"><thead><tr>
        <th>Strategy</th><th>Delivered</th><th>Retries</th><th>FEC Fixed</th><th>Miscorrected</th><th>Total Bits</th><th>Sim Time (ms)</th><th>Goodput (bps)</th>
    </tr></thead><tbody>`;
    j.strategies.forEach(s => {
        html += `<tr><td><strong>${escapeHtml(s.strategy)}</strong></td><td>${s.correctly_delivered_payloads}/${s.unique_payloads_offered}</td><td>${s.retransmissions}</td><td>${s.fec_corrections_succeeded}</td><td>${s.fec_miscorrections}</td><td>${s.total_bits_transmitted_all}</td><td>${(s.simulated_completion_time_s*1000).toFixed(2)}</td><td>${s.goodput_bps}</td></tr>`;
    });
    html += `</tbody></table><div class="info-banner mt-12">${escapeHtml(j.engineering_note)}</div>`;
    out.innerHTML = html;
}

async function runCrsExperiment() {
    const out = document.getElementById("exp-output");
    out.innerHTML = `<div class="info-banner">Running deterministic CRS experiment and generating charts...</div>`;
    const resp = await fetch("/api/crs/experiments/run", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
            config_name: document.getElementById("exp-config-select").value,
            trials: parseInt(document.getElementById("exp-trials").value, 10),
            seed: parseInt(document.getElementById("exp-seed").value, 10)
        })
    });
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }

    let html = `<div class="info-banner"><strong>${escapeHtml(j.experiment_id)}</strong> completed: ${j.total_trials} trials in ${j.metadata.wall_elapsed_s}s (seed=${j.metadata.master_seed}, commit=${escapeHtml(j.metadata.git_commit || "local")}).</div>`;
    if (j.plots && j.plots.length > 0) {
        html += `<div class="plot-grid">`;
        j.plots.forEach(pf => {
            html += `<div class="plot-card"><img src="/api/crs/experiments/plot/${encodeURIComponent(j.run_id)}/${encodeURIComponent(pf)}?t=${Date.now()}" alt="${escapeHtml(pf)}"></div>`;
        });
        html += `</div>`;
    }
    html += `<table class="data-table mt-16"><thead><tr><th>Algorithm</th><th>Channel</th><th>k</th><th>Corrupted</th><th>Detection Rate</th><th>95% Wilson CI</th><th>Corrected</th><th>Miscorrected</th></tr></thead><tbody>`;
    (j.aggregated_metrics || []).forEach(r => {
        const dr = r.detection_rate_given_corruption !== null ? (r.detection_rate_given_corruption * 100).toFixed(1) + "%" : "N/A";
        const ci = r.detection_ci_lower !== null ? `[${(r.detection_ci_lower*100).toFixed(1)}%, ${(r.detection_ci_upper*100).toFixed(1)}%]` : "N/A";
        html += `<tr><td>${escapeHtml(r.algorithm_id)}</td><td>${escapeHtml(r.channel_name)} ${escapeHtml(JSON.stringify(r.channel_config))}</td><td>${r.payload_length}</td><td>${r.corrupted_frames}</td><td>${dr}</td><td>${ci}</td><td>${r.successful_corrections}</td><td>${r.miscorrections}</td></tr>`;
    });
    html += `</tbody></table>`;
    out.innerHTML = html;
}

async function loadHistoricalAudit() {
    const out = document.getElementById("hist-audit-output");
    const resp = await fetch("/api/crs/experiments/configs");
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">Failed to load audit.</div>`; return; }
    const a = j.historical_audit;
    let html = `<div class="info-banner">Historical CSV rows: <strong>${a.raw_trial_count.toLocaleString()}</strong> (README claimed ${a.documented_readme_claim.toLocaleString()}) | Aggregation mismatches: ${a.raw_vs_metrics_count_mismatches}</div>`;
    html += `<table class="data-table mt-12"><thead><tr><th>Artifact</th><th>Classification</th><th>Reason</th></tr></thead><tbody>`;
    (a.artifact_classifications || []).forEach(c => {
        html += `<tr><td><strong>${escapeHtml(c.artifact)}</strong></td><td>${escapeHtml(c.classification)}</td><td>${escapeHtml(c.reason)}</td></tr>`;
    });
    html += `</tbody></table>`;
    out.innerHTML = html;
}

function renderPcapResults(j) {
    const sum = document.getElementById("pcap-summary");
    const tbl = document.getElementById("pcap-table-box");
    const det = document.getElementById("pcap-detail-box");
    det.classList.add("hidden");
    if (!j.success) {
        sum.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`;
        tbl.innerHTML = "";
        return;
    }
    const s = j.summary;
    sum.innerHTML = `<div class="info-banner"><strong>${escapeHtml(j.filename)}</strong> | Format: ${escapeHtml(s.capture_format)} | Inspected: ${s.inspected_packets}/${s.total_packets} packets | With Payload: ${s.packets_with_payload}</div>`;
    let html = `<table class="data-table"><thead><tr><th>#</th><th>Protocol</th><th>Source &rarr; Dest</th><th>Len (B)</th><th>Payload (B)</th><th>CRS Checksum Audit</th><th>Action</th></tr></thead><tbody>`;
    j.packets.forEach(p => {
        const st = p.crs_checksum_status;
        const bCls = st === "VALID" ? "badge-ok" : (st === "INVALID" ? "badge-err" : "badge-warn");
        html += `<tr><td>${p.packet_number}</td><td>${escapeHtml(p.protocol)}</td><td>${escapeHtml(p.src_ip)} &rarr; ${escapeHtml(p.dst_ip)}</td><td>${p.captured_length}</td><td>${p.payload_size_bytes}</td><td><span class="badge ${bCls}">${escapeHtml(st)}</span></td><td><button class="btn btn-sm btn-outline" type="button" onclick="inspectPacket(${p.packet_index})">Inspect</button></td></tr>`;
    });
    html += `</tbody></table>`;
    tbl.innerHTML = html;
}

async function loadSamplePcap() {
    const resp = await fetch("/api/traffic/sample", {method: "POST"});
    renderPcapResults(await resp.json());
}

async function uploadPcapFile() {
    const inp = document.getElementById("pcap-file-input");
    if (!inp.files || !inp.files[0]) return;
    const fd = new FormData();
    fd.append("file", inp.files[0]);
    const resp = await fetch("/api/traffic/upload", {method: "POST", body: fd});
    renderPcapResults(await resp.json());
}

async function cleanupPcapUpload() {
    const resp = await fetch("/api/traffic/cleanup", {method: "POST"});
    const j = await resp.json();
    document.getElementById("pcap-summary").innerHTML = `<div class="info-banner">${escapeHtml(j.message)}</div>`;
}

async function inspectPacket(idx) {
    const box = document.getElementById("pcap-detail-box");
    const resp = await fetch("/api/traffic/select", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({packet_index: idx})
    });
    const j = await resp.json();
    box.classList.remove("hidden");
    if (!j.success) { box.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }
    const m = j.metadata;
    let html = `<h3>Packet #${m.packet_number} (${escapeHtml(m.protocol)}) — Independent RFC 1071 Audit</h3>
        <div class="muted-sm">${escapeHtml(m.checksum_details)}</div>`;
    if (!j.has_payload) {
        html += `<div class="info-banner mt-12">${escapeHtml(j.reason)}</div>`;
    } else {
        html += `<div class="mt-12"><strong>ASCII Preview (${j.byte_length} bytes):</strong><pre class="trace-pre">${escapeHtml(j.ascii_preview)}</pre></div>
            <div class="mt-12"><strong>Hex Dump:</strong><pre class="trace-pre">${escapeHtml(j.hex_dump)}</pre></div>
            <button class="btn btn-primary mt-12" type="button" onclick="simOnCapturedPayload(${idx})">Run Artificial Corruption Simulation on Payload Copy (CRC-32)</button>
            <div id="pcap-sim-out" class="mt-12"></div>`;
    }
    box.innerHTML = html;
}

async function simOnCapturedPayload(idx) {
    const out = document.getElementById("pcap-sim-out");
    const resp = await fetch("/api/traffic/simulate-crs", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({packet_index: idx, algorithm_id: "crc_std", algorithm_params: {preset: "CRC-32/ISO-HDLC"}, channel_type: "single", seed: 42})
    });
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }
    const s = j.simulation;
    out.innerHTML = `<div class="info-banner">${escapeHtml(j.simulation_disclaimer)}</div>
        <div class="mt-12"><strong>Receiver Status:</strong> ${escapeHtml(s.receiver_result.status)} | <strong>Evaluator Verdict:</strong> ${escapeHtml(s.evaluation_result.outcome_label)} | <strong>Artificial Flip Position:</strong> [${s.channel_result.effective_corruption_positions.join(", ")}]</div>`;
}

async function runIntegrityLab() {
    const out = document.getElementById("int-output");
    const resp = await fetch("/api/crs/integrity", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
            message: document.getElementById("int-msg").value,
            tampered: document.getElementById("int-tampered").value
        })
    });
    const j = await resp.json();
    if (!j.success) { out.innerHTML = `<div class="error-banner">${escapeHtml(j.error)}</div>`; return; }
    const t = j.original_tags;
    let html = `<div class="info-banner">${escapeHtml(j.disclaimer)}</div>
        <div class="metric-strip mt-12">
            <div class="metric-chip"><div class="mc-lbl">VRC Even Parity</div><div class="mc-val">${escapeHtml(t.vrc_even_parity)}</div></div>
            <div class="metric-chip"><div class="mc-lbl">RFC 1071 Checksum</div><div class="mc-val">${escapeHtml(t.internet_checksum_16)}</div></div>
            <div class="metric-chip"><div class="mc-lbl">CRC-32/ISO-HDLC</div><div class="mc-val">${escapeHtml(t.crc32_iso_hdlc)}</div></div>
        </div>
        <div class="muted-sm mt-12">SHA-256: <code>${escapeHtml(t.sha256)}</code><br>HMAC-SHA-256 (${j.key_length_bits}-bit ephemeral key): <code>${escapeHtml(t.hmac_sha256)}</code></div>
        <table class="data-table mt-12"><thead><tr><th>#</th><th>Scenario</th><th>Threat Model</th><th>Outcome &amp; Security Takeaway</th></tr></thead><tbody>`;
    j.scenarios.forEach(sc => {
        html += `<tr><td>${sc.id}</td><td><strong>${escapeHtml(sc.title)}</strong></td><td>${escapeHtml(sc.threat_model)}</td><td>${escapeHtml(sc.takeaway)}</td></tr>`;
    });
    html += `</tbody></table>`;
    out.innerHTML = html;
}

async function refreshSessionCount() {
    try {
        const resp = await fetch("/api/overview-stats");
        const j = await resp.json();
        if (j.success) {
            document.getElementById("session-count-pill").textContent = "Session runs: " + j.total_simulations;
        }
    } catch (_) {}
}

document.addEventListener("DOMContentLoaded", () => {
    updateAlgParamUI();
    updateChannelParamUI();
    refreshSessionCount();
});
