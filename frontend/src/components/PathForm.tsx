import { RefreshCw, Route } from "lucide-react";
import type { TopologyNode } from "../types";
import type { usePathAnalysis } from "../hooks/usePathAnalysis";

export function PathForm({ model, segments }: {
  model: ReturnType<typeof usePathAnalysis>;
  segments: TopologyNode[];
}) {
  const {
    src, setSrc, dst, setDst, protocol, setProtocol, icmpType, setIcmpType, port, setPort,
    sourceIp, setSourceIp, destinationIp, setDestinationIp, sourcePort, setSourcePort,
    ipVersion, setIpVersion, state, setState, assumeSession, setAssumeSession, busy,
    invalidatePath, analyze,
  } = model;
  const hasLocalEndpoint = segments.some((n) => n.segment_type === "local");
  const optionLabel = (n: TopologyNode) =>
    `${n.label} (${n.device || n.subtitle})`;
  return (
    <div className="path-controls" onChangeCapture={invalidatePath}>
      <label className="path-endpoint">
        Source
        <select aria-describedby={hasLocalEndpoint ? "source-local-hint" : undefined} aria-label="Source" value={src} onChange={(e) => setSrc(e.target.value)}>
          {segments.map((n) => (
            <option key={n.id} value={n.entity_id}>
              {optionLabel(n)}
            </option>
          ))}
        </select>
        {hasLocalEndpoint && <small className="path-field-hint" id="source-local-hint">機器からの通信は「機器自身」を選択</small>}
      </label>
      <label className="path-endpoint">
        Destination
        <select aria-describedby={hasLocalEndpoint ? "destination-local-hint" : undefined} aria-label="Destination" value={dst} onChange={(e) => setDst(e.target.value)}>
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
        <input aria-label="Source IP" aria-describedby="source-ip-hint" value={sourceIp} onChange={(e) => setSourceIp(e.target.value)} placeholder="省略時はSegment範囲" />
        <small className="path-field-hint" id="source-ip-hint">別ルーター配下のIPも指定できます。Sourceを通信の入口として評価します。省略時はSegment範囲です。</small>
      </label>
      <label className="path-endpoint">
        Destination IP
        <input aria-label="Destination IP" aria-describedby="destination-ip-hint" value={destinationIp} onChange={(e) => setDestinationIp(e.target.value)} placeholder="省略時はSegment範囲" />
        <small className="path-field-hint" id="destination-ip-hint">NATを使う場合は変換前のIPを指定</small>
      </label>
      <label>
        Protocol
        <select
          value={protocol}
          onChange={(e) => setProtocol(e.target.value)}
        >
          <option>tcp</option>
          <option>udp</option>
          <option value="icmp">{ipVersion === "6" ? "icmpv6" : "icmp"}</option>
        </select>
      </label>
      <label>
        IP family
        <select value={ipVersion} onChange={(e) => {
          setIpVersion(e.target.value);
          setIcmpType(e.target.value === "6" ? "128" : "8");
        }}>
          <option value="4">IPv4</option>
          <option value="6">IPv6</option>
        </select>
      </label>
      {protocol === "icmp" && (
        <label>
          ICMP type
          <input type="number" min="0" max="255" value={icmpType}
            onChange={(e) => setIcmpType(e.target.value)} placeholder="未指定" />
        </label>
      )}
      <label>
        Source port
        <input
          disabled={protocol === "icmp"}
          value={sourcePort}
          inputMode="numeric"
          onChange={(e) => setSourcePort(e.target.value)}
          placeholder="any"
        />
      </label>
      <label>
        Port
        <input
          disabled={protocol === "icmp"}
          value={port}
          inputMode="numeric"
          onChange={(e) => setPort(e.target.value)}
          placeholder="any"
        />
      </label>
      <label>
        State
        <select
          value={state}
          onChange={(e) => {
            setState(e.target.value);
            if (e.target.value === "new") setAssumeSession(false);
          }}
        >
          <option value="new">new</option>
          <option value="established">established</option>
          <option value="related">related</option>
        </select>
      </label>
      <div className="path-actions">
        {state !== "new" && (
          <label className="session-assumption">
            <input
              type="checkbox"
              checked={assumeSession}
              onChange={(e) => setAssumeSession(e.target.checked)}
            />
            既存セッションを仮定
          </label>
        )}
        <button className="primary" onClick={analyze} disabled={busy}>
          {busy ? <RefreshCw className="spin" /> : <Route />}経路を解析
        </button>
      </div>
    </div>
  );
}
