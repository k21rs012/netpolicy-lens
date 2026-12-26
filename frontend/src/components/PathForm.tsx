import { RefreshCw, Route } from "lucide-react";
import { pathStates } from "../policyPath";
import type { TopologyNode } from "../types";
import type { usePathAnalysis } from "../hooks/usePathAnalysis";

export function PathForm({ model, segments }: {
  model: ReturnType<typeof usePathAnalysis>;
  segments: TopologyNode[];
}) {
  const {
    src, dst, protocol, icmpType, port, sourceIp, destinationIp, sourcePort, ipVersion,
    state, assumeSession, busy, update, usesPorts, ready, analyze,
  } = model;
  const hasLocalEndpoint = segments.some((n) => n.segment_type === "local");
  const optionLabel = (n: TopologyNode) =>
    `${n.label} (${n.device || n.subtitle})`;
  return (
    <div className="path-controls">
      <label className="path-endpoint">
        Source
        <select aria-describedby={hasLocalEndpoint ? "source-local-hint" : undefined} aria-label="Source" value={src} onChange={(e) => update({ src: e.target.value })}>
          {!src && <option value="">入口を選択</option>}
          {segments.filter(n => !n.destination_only).map((n) => (
            <option key={n.id} value={n.entity_id}>
              {optionLabel(n)}
            </option>
          ))}
        </select>
        {hasLocalEndpoint && <small className="path-field-hint" id="source-local-hint">機器からの通信は「機器自身」を選択</small>}
      </label>
      <label className="path-endpoint">
        Destination
        <select aria-describedby={hasLocalEndpoint ? "destination-local-hint" : undefined} aria-label="Destination" value={dst} onChange={(e) => update({ dst: e.target.value })}>
          {!dst && <option value="">宛先を選択</option>}
          {segments.map((n) => (
            <option key={n.id} value={n.entity_id}>
              {optionLabel(n)}
            </option>
          ))}
        </select>
        {hasLocalEndpoint && <small className="path-field-hint" id="destination-local-hint">機器への通信は「機器自身」を選択</small>}
      </label>
      <label className="path-endpoint">
        Source IP
        <input aria-label="Source IP" aria-describedby="source-ip-hint" value={sourceIp} onChange={(e) => update({ sourceIp: e.target.value })} placeholder="省略時はSegment範囲" />
        <small className="path-field-hint" id="source-ip-hint">別ルーター配下のIPも指定できます。Sourceを通信の入口として評価します。省略時はSegment範囲です。</small>
      </label>
      <label className="path-endpoint">
        Destination IP
        <input aria-label="Destination IP" aria-describedby="destination-ip-hint" value={destinationIp} onChange={(e) => update({ destinationIp: e.target.value })} placeholder="省略時はSegment範囲" />
        <small className="path-field-hint" id="destination-ip-hint">NATを使う場合は変換前のIPを指定</small>
      </label>
      <label>
        Protocol
        <select
          value={protocol}
          onChange={(e) => update({ protocol: e.target.value })}
        >
          {!protocol && <option value="">選択してください</option>}
          <option>tcp</option>
          <option>udp</option>
          <option>sctp</option>
          <option value="icmp">{ipVersion === "6" ? "icmpv6" : "icmp"}</option>
        </select>
      </label>
      <label>
        IP family
        <select value={ipVersion} onChange={(e) => {
          update({ ipVersion: e.target.value, icmpType: e.target.value === "6" ? "128" : "8" });
        }}>
          {!ipVersion && <option value="">選択してください</option>}
          <option value="4">IPv4</option>
          <option value="6">IPv6</option>
        </select>
      </label>
      {protocol === "icmp" && (
        <label>
          ICMP type
          <input type="number" min="0" max="255" value={icmpType}
            onChange={(e) => update({ icmpType: e.target.value })} placeholder="未指定" />
        </label>
      )}
      <label>
        Source port
        <input
          disabled={!usesPorts}
          value={sourcePort}
          inputMode="numeric"
          onChange={(e) => update({ sourcePort: e.target.value })}
          placeholder="any"
        />
      </label>
      <label>
        Port
        <input
          disabled={!usesPorts}
          value={port}
          inputMode="numeric"
          onChange={(e) => update({ port: e.target.value })}
          placeholder="any"
        />
      </label>
      <label>
        State
        <select
          value={state}
          onChange={(e) => {
            update({ state: e.target.value, assumeSession: false });
          }}
        >
          {!state && <option value="">選択してください</option>}
          {pathStates.map(value => <option key={value}>{value}</option>)}
        </select>
      </label>
      <div className="path-actions">
        {(state === "established" || state === "related") && (
          <label className="session-assumption">
            <input
              type="checkbox"
              checked={assumeSession}
              onChange={(e) => update({ assumeSession: e.target.checked })}
            />
            既存セッションを仮定
          </label>
        )}
        <button className="primary" onClick={analyze} disabled={busy || !ready}>
          {busy ? <RefreshCw className="spin" /> : <Route />}経路を解析
        </button>
      </div>
    </div>
  );
}
