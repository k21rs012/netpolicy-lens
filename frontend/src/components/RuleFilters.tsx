import { useId, useMemo } from "react";
import { RotateCcw, Search, SlidersHorizontal } from "lucide-react";
import type { Device, Policy } from "../types";
import type { RuleFilters as Filters } from "../policySearch";

const groups = [
  { value: "permit", label: "許可" },
  { value: "deny", label: "拒否" },
  { value: "disabled", label: "無効" },
  { value: "all", label: "すべて" },
] as const;
export type Group = typeof groups[number]["value"];

function options(values: string[]) {
  return [...new Set(values)].sort().map(value => <option key={value}>{value}</option>);
}

export function RuleFilters({ items, devices, standalone, filters, update, reset, group, selectGroup, counts, expanded, toggle }: {
  items: Policy[];
  devices: Device[];
  standalone: boolean;
  filters: Filters;
  update: (key: keyof Filters, value: string) => void;
  reset: () => void;
  group: Group;
  selectGroup: (group: Group) => void;
  counts: Record<Group, number>;
  expanded: boolean;
  toggle: () => void;
}) {
  const id = useId();
  const choices = useMemo(() => ({
    device: options(items.map(p => p.device)),
    vendor: options(devices.map(d => d.vendor)),
    os: options(devices.map(d => d.network_os)),
    action: options(items.map(p => p.action)),
    protocol: options(items.flatMap(p => p.protocol)),
    hasDisabled: items.some(p => p.enabled === false),
  }), [items, devices]);
  const fields = (key: keyof Filters) => ({
    value: filters[key],
    onChange: (event: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => update(key, event.target.value),
  });
  const extra = Object.entries(filters).filter(([key, value]) => value && !["query", "device"].includes(key)).length;
  return (
    <>
      <div className="policy-rules-filters">
        <div className="rule-actions" role="radiogroup" aria-label="設定ルールの動作">
          {groups.map(({ value, label }) => value === "disabled" && !choices.hasDisabled ? null : (
            <label key={value}>
              <input type="radio" name={id} value={value} checked={group === value}
                aria-label={label} aria-description={`${counts[value]}件`} onChange={() => selectGroup(value)} />
              {label} <span>{counts[value]}</span>
            </label>
          ))}
        </div>
        <select aria-label={standalone ? "ポリシーのデバイス" : "設定ルールの機器"} {...fields("device")}>
          <option value="">すべての機器</option>
          {choices.device}
        </select>
        <label className="rule-search">
          <Search />
          <input type="search" aria-label={standalone ? "ポリシーを検索" : "設定ルールを検索"}
            placeholder="ACL名・IP・ポート・IFで検索" {...fields("query")} />
        </label>
        <button className="rule-filter-toggle" aria-controls={id} aria-expanded={expanded} onClick={toggle}>
          <SlidersHorizontal />詳細条件{extra > 0 && ` (${extra})`}
        </button>
      </div>
      <div className="rule-advanced" id={id} hidden={!expanded}>
        <label>ベンダー<select aria-label="ポリシーのベンダー" {...fields("vendor")}>
          <option value="">ALL</option>{choices.vendor}
        </select></label>
        <label>OS<select aria-label="ポリシーのOS" {...fields("networkOs")}>
          <option value="">ALL</option>{choices.os}
        </select></label>
        <label>動作の指定<select aria-label="ポリシーのアクション" {...fields("action")}>
          <option value="">すべての動作</option>{choices.action}
        </select></label>
        <label>プロトコル<select aria-label="ポリシーのプロトコル" {...fields("protocol")}>
          <option value="">ALL</option>{choices.protocol}
        </select></label>
        <label>送信元<input aria-label="ポリシーの送信元" placeholder="IP・CIDR・Zone" {...fields("source")} /></label>
        <label>宛先<input aria-label="ポリシーの宛先" placeholder="IP・CIDR・Zone" {...fields("destination")} /></label>
        <label>送信元ポート<input aria-label="ポリシーの送信元ポート" placeholder="例 1024-65535" {...fields("sourcePort")} /></label>
        <label>宛先ポート<input aria-label="ポリシーのポート" placeholder="例 443" {...fields("port")} /></label>
        <div>
          <span>IP・ポートは指定範囲と重なるルールを検索します。すべてを対象とする条件は「any」で検索できます。</span>
          <button onClick={reset}><RotateCcw />条件をクリア</button>
        </div>
      </div>
    </>
  );
}
