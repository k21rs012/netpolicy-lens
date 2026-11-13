import { useState } from "react";
import type { Policy } from "../types";

const directions: Record<string, string> = { in: "受信", out: "送信", forward: "転送", zone: "Zone間", global: "全体" };
const address = (values: string[], negate?: boolean) => `${negate ? "除外: " : ""}${values.map(v => ["any", "all", "*"].includes(v) ? "any（すべて）" : v).join(", ")}`;

export function PolicyRules({ items }: { items: Policy[] }) {
  const [action, setAction] = useState("permit");
  const [query, setQuery] = useState("");
  const [device, setDevice] = useState("");
  const [limit, setLimit] = useState(25);
  const rows = items.filter(p => (!action || p.action === action || (action === "deny" && p.action === "reject")) &&
    (!device || p.device === device) && JSON.stringify(p).toLowerCase().includes(query.toLowerCase()));
  return <section className="panel policy-rules" aria-label="設定上のACL・Policy">
    <details className="policy-rules-disclosure"><summary>設定上のACL・Policyを確認 <span>{items.length}ルール</span></summary>
    <p>宛先Segmentや経路が未確定でも、設定に記載された許可・拒否を確認できます。経路解析の通信条件とは独立した一覧です。先行ルール・適用方向・NATによって結果が変わるため、permitの記載だけで到達を保証しません。</p>
    <div className="policy-rules-filters">
      <label>動作<select aria-label="設定ルールの動作" value={action} onChange={e => { setAction(e.target.value); setLimit(25); }}>
        <option value="permit">permit（許可の記載）</option><option value="deny">deny / reject（拒否の記載）</option><option value="">すべて</option>
      </select></label>
      <label>機器<select aria-label="設定ルールの機器" value={device} onChange={e => { setDevice(e.target.value); setLimit(25); }}><option value="">すべて</option>{[...new Set(items.map(p => p.device))].map(d => <option key={d}>{d}</option>)}</select></label>
      <label>ルール検索<input aria-label="設定ルールを検索" placeholder="ACL名・IP・Interface" value={query} onChange={e => { setQuery(e.target.value); setLimit(25); }} /></label>
    </div>
    <div className="policy-rule-list">
      {rows.slice(0, limit).map((p, i) => <article className="policy-rule-card" key={`${p.id}:${i}`}>
        <div className="policy-rule-title"><strong>{p.name} · #{p.sequence}</strong><span>{p.action}{p.enabled === false ? " · 無効" : ""}</span></div>
        <div className="policy-rule-binding">{p.device} · {p.interface ? `${p.interface} / ${directions[p.direction || ""] || "方向未確定"}` : p.from_zone || p.to_zone ? `${p.from_zone || "any"} → ${p.to_zone || "any"}` : directions[p.direction || ""] || "適用先未確認（定義のみ・NAT／管理用など）"}{p.ip_version ? ` · IPv${p.ip_version}` : ""}</div>
        <dl><div><dt>送信元</dt><dd>{address(p.src, p.src_negate)}</dd></div><div><dt>宛先</dt><dd>{address(p.dst, p.dst_negate)}</dd></div><div><dt>通信条件</dt><dd>{p.protocol.join(", ")} · 送信元port {(p.src_ports || ["any"]).join(", ")} → 宛先port {p.dst_ports.join(", ")}{p.states?.length ? ` · state: ${p.states.join(", ")}` : ""}{p.icmp_type != null ? ` · ICMP type: ${p.icmp_type}` : ""}</dd></div></dl>
        {(p.confidence === "PARTIAL" || !!p.unsupported_matches?.length) && <p className="policy-rule-warning">条件・適用順に未確定部分があります。{p.unsupported_matches?.join(" / ")}</p>}
        {p.trace && <details><summary>設定行を見る · {p.trace.source_file}:{p.trace.line_start}</summary><pre>{p.trace.raw_config}</pre></details>}
      </article>)}
      {!rows.length && <p>該当する設定ルールはありません。</p>}
    </div>
    {rows.length > limit && <button onClick={() => setLimit(limit + 25)}>次の25件を表示</button>}
  </details></section>;
}
