import type { NatEffect, Packet, Trace } from "../types";

export function packetSummary(packet: Packet) {
  const endpoint = (addresses: string[], port: number | null) =>
    `${addresses.join(", ") || "不明"}${port != null ? ` (port ${port})` : ""}`;
  return `${endpoint(packet.source_addresses, packet.source_port)} → ${endpoint(packet.destination_addresses, packet.destination_port)}`;
}

export function ConfigLine({ trace }: { trace: NonNullable<Trace["trace"]> }) {
  return (
    <>
      <code>{trace.raw_config}</code>
      <small>{trace.source_file}:{trace.line_start}</small>
    </>
  );
}

const labels = { MATCH: "NAT対象", EXCLUDED: "NAT対象外", PARTIAL: "対象未確定" };

export function NatEvidence({ effects, preview = false }: { effects: NatEffect[]; preview?: boolean }) {
  return (
    <div className="nat-evidence">
      {preview && <p>選択した出口を仮定して照合しました。経路と実際の変換は未確定です。</p>}
      {effects.map((item, index) => (
        <div key={index} className="nat-entry">
          {item.acl && (
            <div className="nat-selector">
              <strong>{labels[item.acl.result]}</strong>
              <span>{item.acl.reason}</span>
            </div>
          )}
          {!preview && (
            <div className="nat-translation">
              NAT: {item.name} · {item.applied ? "適用済み" : item.type === "exclude" && item.confidence === "EXACT" ? "除外" : "未適用"} · {item.confidence}
              {item.before && item.after && item.applied && (
                <><br />変換前: {packetSummary(item.before)}<br />変換後: {packetSummary(item.after)}</>
              )}
            </div>
          )}
          {item.note && item.note !== item.acl?.reason && <p>{item.note}</p>}
          {!preview && item.evaluation_order && <small>{item.evaluation_order}</small>}
          {(item.trace || item.acl?.trace) && (
            <details>
              <summary>NATの設定行</summary>
              {item.acl?.trace && <ConfigLine trace={item.acl.trace} />}
              {item.trace && <ConfigLine trace={item.trace} />}
            </details>
          )}
        </div>
      ))}
    </div>
  );
}
