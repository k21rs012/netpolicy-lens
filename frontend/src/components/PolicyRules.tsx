import { useId, useMemo, useState } from "react";
import {
  Check, ChevronDown, FileCode2, Info, Search, ShieldCheck, TriangleAlert, X,
} from "lucide-react";

import type { Policy } from "../types";

const pageSize = 25;
const directions: Record<string, string> = {
  in: "受信", out: "送信", forward: "転送", zone: "Zone間", global: "全体",
};
const actionFilters = [
  { value: "permit", label: "許可" },
  { value: "deny", label: "拒否" },
  { value: "all", label: "すべて" },
] as const;
type ActionFilter = typeof actionFilters[number]["value"];

function binding(p: Policy) {
  const direction = directions[p.direction || ""];
  if (p.interface) return `${p.interface} / ${direction || "方向未確定"}`;
  if (p.from_zone || p.to_zone) return `${p.from_zone || "any"} → ${p.to_zone || "any"}`;
  return direction || "適用先未確認（定義のみ・NAT／管理用など）";
}

function Endpoint({ label, values, negate, ports = ["any"], usesPorts }: {
  label: string;
  values: string[];
  negate?: boolean;
  ports?: string[];
  usesPorts: boolean;
}) {
  return (
    <td className="rule-endpoint">
      <span className="rule-label">{label}</span>
      <div>
        {negate && <strong className="rule-negate">除外 </strong>}
        <code>{values.map(v => ["any", "all", "*"].includes(v) ? "any（すべて）" : v).join(", ")}</code>
        {!!ports.length && (usesPorts || ports.some(v => v !== "any")) && (
          <small>ポート <code>{ports.join(", ")}</code></small>
        )}
      </div>
    </td>
  );
}

function RuleRow({ rule: p }: { rule: Policy }) {
  const traceId = useId();
  const [expanded, setExpanded] = useState(false);
  const rejects = p.action === "deny" || p.action === "reject";
  const usesPorts = p.protocol.some(value => ["tcp", "udp", "sctp"].includes(value.toLowerCase()));
  const warning = p.unsupported_matches?.join(" / ") ||
    (p.confidence === "PARTIAL" ? "条件または適用順を確定できません。" : "");
  const trace = p.trace;
  return (
    <tbody className="policy-rule-card">
      <tr className="rule-main">
        <td className="rule-decision">
          <span className={`rule-action ${p.action}`}>
            {p.action === "permit" ? <Check /> : rejects ? <X /> : null}
            {p.action}
          </span>
          {p.enabled === false && <small>無効</small>}
        </td>
        <th scope="row" className="rule-name">
          <strong>{p.name}</strong> <span>#{p.sequence}</span>
          <small>{p.device} · {binding(p)}</small>
        </th>
        <Endpoint label="送信元" values={p.src} negate={p.src_negate} ports={p.src_ports} usesPorts={usesPorts} />
        <Endpoint label="宛先" values={p.dst} negate={p.dst_negate} ports={p.dst_ports} usesPorts={usesPorts} />
        <td className="rule-service">
          <span className="rule-label">通信条件</span>
          <div>
            <code>{p.protocol.join(", ").toUpperCase()}</code>
            {p.ip_version && <small>IPv{p.ip_version}</small>}
            {p.icmp_type != null && <small>ICMP type {p.icmp_type}</small>}
            {!!p.states?.length && <small>状態 {p.states.join(", ")}</small>}
          </div>
        </td>
        <td className="rule-source">
          {trace ? (
            <button type="button" aria-expanded={expanded} aria-controls={traceId}
              onClick={() => setExpanded(value => !value)}
              title={`${trace.source_file}:${trace.line_start}`}
              aria-label={`設定行を見る ${trace.source_file}:${trace.line_start}`}>
              <FileCode2 />
              <span className="rule-file">{trace.source_file}</span>
              <b>:{trace.line_start}</b>
              <ChevronDown className="rule-chevron" />
            </button>
          ) : <small>設定行なし</small>}
        </td>
      </tr>
      {warning && (
        <tr><td colSpan={6}>
          <div className="policy-rule-warning"><TriangleAlert /><span>{warning}</span></div>
        </td></tr>
      )}
      {trace && (
        <tr hidden={!expanded} id={traceId}>
          <td colSpan={6}>
            <div className="rule-config">
              <div>{trace.source_file}:{trace.line_start}</div>
              <pre>{trace.raw_config}</pre>
            </div>
          </td>
        </tr>
      )}
    </tbody>
  );
}

export function PolicyRules({ items }: { items: Policy[] }) {
  const groupName = useId();
  const [action, setAction] = useState<ActionFilter>("permit");
  const [query, setQuery] = useState("");
  const [device, setDevice] = useState("");
  const [limit, setLimit] = useState(pageSize);
  const devices = useMemo(() => [...new Set(items.map(p => p.device))], [items]);
  const groups = useMemo(() => {
    const search = query.trim().toLowerCase();
    const all = items.filter(p => (!device || p.device === device) &&
      (!search || JSON.stringify(p).toLowerCase().includes(search)));
    return {
      all,
      permit: all.filter(p => p.action === "permit"),
      deny: all.filter(p => p.action === "deny" || p.action === "reject"),
    };
  }, [items, device, query]);
  const rows = groups[action];

  return (
    <section className="panel policy-rules" aria-label="設定上のACL・Policy">
      <details className="policy-rules-disclosure">
        <summary>
          <ShieldCheck className="rule-shield" />
          <strong>設定上のACL・Policyを確認</strong>
          <span>全{items.length}件</span>
          <ChevronDown className="rule-chevron" />
        </summary>
        <p className="policy-rules-note">
          <Info />
          <span>経路解析の条件は反映されません。先行ルールや適用方向、NATによっては、permit でも通信できない場合があります。</span>
        </p>
        <div className="policy-rules-filters">
          <div className="rule-actions" role="radiogroup" aria-label="設定ルールの動作">
            {actionFilters.map(({ value, label }) => (
              <label key={value}>
                <input type="radio" name={groupName} value={value} checked={action === value}
                  aria-label={label} aria-description={`${groups[value].length}件`} onChange={() => { setAction(value); setLimit(pageSize); }} />
                {label} <span>{groups[value].length}</span>
              </label>
            ))}
          </div>
          <select aria-label="設定ルールの機器" value={device}
            onChange={e => { setDevice(e.target.value); setLimit(pageSize); }}>
            <option value="">すべての機器</option>
            {devices.map(d => <option key={d}>{d}</option>)}
          </select>
          <label className="rule-search">
            <Search />
            <input type="search" aria-label="設定ルールを検索" placeholder="ACL名・IP・インターフェースで検索"
              value={query} onChange={e => { setQuery(e.target.value); setLimit(pageSize); }} />
          </label>
        </div>
        {rows.length ? (
          <table className="policy-rule-list" aria-label="設定ルール一覧">
            <thead>
              <tr>
                <th>動作</th><th>ルール・適用先</th><th>送信元</th><th>宛先</th><th>通信条件</th><th>設定行</th>
              </tr>
            </thead>
            {rows.slice(0, limit).map((p, i) => <RuleRow key={`${p.id}:${i}`} rule={p} />)}
          </table>
        ) : (
          <div className="policy-rules-empty">
            該当する設定ルールはありません。
            {!!items.length && <button onClick={() => {
              setQuery(""); setDevice(""); setAction("all"); setLimit(pageSize);
            }}>すべてのルールを表示</button>}
          </div>
        )}
        {rows.length > limit && (
          <div className="policy-rules-more">
            <span>{rows.length}件中 {limit}件を表示</span>
            <button onClick={() => setLimit(limit + pageSize)}>
              次の{Math.min(pageSize, rows.length - limit)}件を表示 <ChevronDown />
            </button>
          </div>
        )}
      </details>
    </section>
  );
}
