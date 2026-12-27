import { useId, useMemo, useState } from "react";
import {
  ChevronDown, FileCode2, Info, Route, ShieldCheck, TriangleAlert,
} from "lucide-react";

import type { Device, Policy } from "../types";
import { emptyFilters, filterRules, isAny, type RuleFilters as Filters } from "../policySearch";
import { RuleFilters, type Group } from "./RuleFilters";
import { RuleAction } from "./RuleAction";
import { portProtocols } from "../policyPath";

const pageSize = 25;
const directions: Record<string, string> = {
  in: "受信", out: "送信", forward: "転送", zone: "Zone間", global: "全体",
};
function binding(p: Policy) {
  const direction = directions[p.direction || ""];
  if (p.interface) return `${p.interface} / ${direction || "方向未確定"}${p.nat_usage ? " · NAT対象の選択にも使用" : ""}`;
  if (p.nat_usage) return "NAT対象の選択（転送可否は別判定）";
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
        <code>{values.map(v => isAny(v) ? "any（すべて）" : v).join(", ")}</code>
        {!!ports.length && (usesPorts || ports.some(v => !isAny(v))) && (
          <small>ポート <code>{ports.join(", ")}</code></small>
        )}
      </div>
    </td>
  );
}

function RuleRow({ rule: p, openPath }: { rule: Policy; openPath: () => void }) {
  const traceId = useId();
  const [expanded, setExpanded] = useState(false);
  const grouped = (p.services?.length ?? 0) > 1 || !!p.service_negate || !!p.services?.[0]?.unresolved;
  const usesPorts = p.protocol.some(value => portProtocols.includes(value.toLowerCase()));
  const warning = p.unsupported_matches?.join(" / ") ||
    (p.confidence === "PARTIAL" || p.confidence === "UNKNOWN" ? "条件または適用順を確定できません。" : "");
  const trace = p.trace;
  return (
    <tbody className="policy-rule-card">
      <tr className="rule-main">
        <td className="rule-decision">
          <RuleAction policy={p} />
          {p.jump_target && <small>→ {p.jump_target}</small>}
        </td>
        <th scope="row" className="rule-name">
          <strong>{p.name}</strong> <span>#{p.sequence}</span>
          <small>{p.device} · {binding(p)}</small>
        </th>
        <Endpoint label="送信元" values={p.src} negate={p.src_negate} ports={grouped ? [] : p.src_ports} usesPorts={usesPorts} />
        <Endpoint label="宛先" values={p.dst} negate={p.dst_negate} ports={grouped ? [] : p.dst_ports} usesPorts={usesPorts} />
        <td className="rule-service">
          <span className="rule-label">通信条件</span>
          <div>
            {p.service_negate && <strong className="rule-negate">除外 </strong>}
            {grouped ? p.services?.map((s, i) => (
              <div key={i}>
                {s.unresolved ? <span>未解決 {s.unresolved}</span> : (
                  <code>{s.protocol.toUpperCase()} {s.src_ports.join(", ")} → {s.dst_ports.join(", ")}</code>
                )}
              </div>
            )) : <code>{p.protocol.join(", ").toUpperCase()}</code>}
            {p.ip_version && <small>IPv{p.ip_version}</small>}
            {p.icmp_type != null && <small>ICMP type {p.icmp_type}</small>}
            {!!p.states?.length && <small>状態 {p.states.join(", ")}</small>}
          </div>
        </td>
        <td className="rule-source">
          {trace ? (
            <button type="button" className="rule-trace" aria-expanded={expanded} aria-controls={traceId}
              onClick={() => setExpanded(value => !value)}
              title={`${trace.source_file}:${trace.line_start}`}
              aria-label={`設定行を見る ${trace.source_file}:${trace.line_start}`}>
              <FileCode2 />
              <span className="rule-file">{trace.source_file}</span>
              <b>:{trace.line_start}</b>
              <ChevronDown className="rule-chevron" />
            </button>
          ) : <small>設定行なし</small>}
          <button type="button" className="rule-to-path" onClick={openPath}
            aria-label={`Pathで確認 ${p.device} ${p.name} #${p.sequence}`}>
            <Route />Pathで確認
          </button>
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

export interface PolicyListProps {
  items: Policy[];
  devices: Device[];
  onPath: (rule: Policy, filters: Filters) => void;
}

export function PolicyRules(props: PolicyListProps) {
  return (
    <section className="panel policy-rules" aria-label="設定上のACL・Policy">
      <details className="policy-rules-disclosure">
        <summary>
          <ShieldCheck className="rule-shield" />
          <strong>設定上のACL・Policyを確認</strong>
          <span>全{props.items.length}件</span>
          <ChevronDown className="rule-chevron" />
        </summary>
        <PolicyList {...props} />
      </details>
    </section>
  );
}

export function PolicyList({ items, devices, onPath, standalone = false }: PolicyListProps & { standalone?: boolean }) {
  const [group, setGroup] = useState<Group>(standalone ? "all" : "permit");
  const [filters, setFilters] = useState(emptyFilters);
  const [expanded, setExpanded] = useState(() => standalone && !window.matchMedia("(max-width: 660px)").matches);
  const [limit, setLimit] = useState(pageSize);
  const owners = useMemo(() => new Map(devices.map(d => [d.id, d])), [devices]);
  const groups = useMemo(() => {
    const all = filterRules(items, owners, filters);
    return {
      all,
      permit: all.filter(p => p.enabled !== false && p.action === "permit"),
      deny: all.filter(p => p.enabled !== false && (p.action === "deny" || p.action === "reject")),
      disabled: all.filter(p => p.enabled === false),
    };
  }, [items, owners, filters]);
  const rows = groups[group];
  function reset() {
    setFilters(emptyFilters);
    setGroup("all");
    setLimit(pageSize);
  }

  return (
    <>
      <div className="policy-rules-note">
        <Info />
        <span>先行ルールや適用方向、NATによっては、permit でも通信できない場合があります。</span>
        {standalone && <span className="result-count" role="status">{rows.length} / {items.length} 件</span>}
      </div>
      <RuleFilters items={items} devices={devices} standalone={standalone} expanded={expanded}
        toggle={() => setExpanded(value => !value)} filters={filters} group={group}
        counts={{ all: groups.all.length, permit: groups.permit.length, deny: groups.deny.length, disabled: groups.disabled.length }}
        selectGroup={value => {
          setGroup(value);
          setFilters(current => ({ ...current, action: "" }));
          setLimit(pageSize);
        }}
        update={(key, value) => {
          if (key === "action") setGroup("all");
          setFilters(current => ({ ...current, [key]: value }));
          setLimit(pageSize);
        }}
        reset={reset} />
      {rows.length ? (
        <table className="policy-rule-list" aria-label="設定ルール一覧">
          <thead>
            <tr>
              <th>動作</th><th>ルール・適用先</th><th>送信元</th><th>宛先</th><th>通信条件</th><th>設定行・経路</th>
            </tr>
          </thead>
          {rows.slice(0, limit).map((p, i) => <RuleRow key={`${p.id}:${i}`} rule={p} openPath={() => onPath(p, filters)} />)}
        </table>
      ) : (
        <div className="policy-rules-empty">
          該当する設定ルールはありません。
          {!!items.length && <button onClick={reset}>すべてのルールを表示</button>}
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
    </>
  );
}
