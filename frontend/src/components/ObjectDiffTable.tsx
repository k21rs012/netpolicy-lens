import { Check } from "lucide-react";
import type { ObjectDiff } from "../types";

const changeLabel: Record<ObjectDiff["change"], string> = {
  ADDED: "追加",
  REMOVED: "削除",
  CHANGED: "変更",
};
const valueText = (value: unknown): string =>
  Array.isArray(value) ? value.map(valueText).join(", ") :
    value == null ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value);

function objectLabel(kind: string, value: ObjectDiff["before"]) {
  if (!value) return "—";
  if (kind === "route" || kind === "nat") {
    return value.trace?.raw_config || valueText(value);
  }
  return value.name || value.id || "—";
}
export function ObjectDiffTable({ items }: { items: ObjectDiff[] }) {
  return items.length ? (
    <div className="table-scroll">
      <table className="data-table diff-table">
        <thead>
          <tr>
            <th>変更</th>
            <th>対象</th>
            <th>変更フィールド</th>
            <th>Before</th>
            <th>After</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={`${item.kind}:${item.key}:${item.change}`}>
              <td>
                <span className={`change ${item.change.toLowerCase()}`}>
                  {changeLabel[item.change]}
                </span>
              </td>
              <td>
                <b>{item.key}</b>
                <small>{item.kind.toUpperCase()}</small>
              </td>
              <td>
                {item.fields.length
                  ? item.fields.map((x) => <code key={x.field}>{x.field}</code>)
                  : "—"}
              </td>
              <td>
                {item.fields.length ? (
                  item.fields.map((x) => (
                    <small key={x.field}>
                      {x.field}: {valueText(x.before)}
                    </small>
                  ))
                ) : (
                  <small>{objectLabel(item.kind, item.before)}</small>
                )}
              </td>
              <td>
                {item.fields.length ? (
                  item.fields.map((x) => (
                    <small key={x.field}>
                      {x.field}: {valueText(x.after)}
                    </small>
                  ))
                ) : (
                  <small>{objectLabel(item.kind, item.after)}</small>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  ) : (
    <div className="diff-none">
      <Check />
      変更はありません
    </div>
  );
}
