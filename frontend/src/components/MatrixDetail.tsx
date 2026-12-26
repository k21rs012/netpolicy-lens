import { ChevronRight, CircleHelp, FileCode2, X } from "lucide-react";
import type { Cell, Segment } from "../types";
import { NatEvidence } from "./NatEvidence";
import { Status } from "./Status";

export function Detail({
  cell,
  segments,
  close,
}: {
  cell: Cell;
  segments: Segment[];
  close: () => void;
}) {
  const name = (id: string) => segments.find((s) => s.id === id)?.name || id;
  return (
    <aside
      className="drawer"
      role="dialog"
      aria-modal="true"
      aria-label="通信判定の詳細"
    >
      <div className="drawer-head">
        <div>
          <small>通信判定の詳細</small>
          <h2>
            {name(cell.source)} <ChevronRight /> {name(cell.destination)}
          </h2>
        </div>
        <button
          className="icon"
          aria-label="詳細を閉じる"
          title="閉じる"
          onClick={close}
        >
          <X />
        </button>
      </div>
      <div className="verdict">
        <Status value={cell.result} />
        <p>
          {cell.reason || (cell.result === "UNKNOWN"
            ? "明示的なポリシー根拠を確認できません。安全のため許可とは判定しません。"
            : "一致した設定ルールに基づく静的解析結果です。")}
          {cell.evaluation === "path" && <small>条件: {cell.query} · Segment全体 / 新規通信。特定IP・送信元port・IP familyはPath traceで指定できます。</small>}
        </p>
      </div>
      {(cell.allowed.length > 0 || cell.denied.length > 0) && (
        <div className="split">
          <section>
            <label>許可</label>
            {cell.allowed.map((x) => (
              <span className="service allow" key={x}>
                {x}
              </span>
            ))}
          </section>
          <section>
            <label>拒否</label>
            {cell.denied.map((x) => (
              <span className="service deny" key={x}>
                {x}
              </span>
            ))}
          </section>
        </div>
      )}
      {!!cell.destination_ranges?.length && (
        <section className="destination-ranges" aria-label="宛先範囲別の判定">
          <h3>宛先範囲別の判定</h3>
          {cell.destination_ranges.map((range, index) => (
            <div key={index}>
              <code>{range.addresses.join(", ")}</code>
              <Status value={range.result} />
              <small>{range.protocol.toUpperCase()} · 経路 {range.path_index}{range.reason ? ` · ${range.reason}` : ""}</small>
            </div>
          ))}
        </section>
      )}
      <h3>Rule trace</h3>
      {cell.traces.length ? (
        cell.traces.map((t, i) => (
          <div className="trace" key={i}>
            <div className="trace-line">
              <span>{i + 1}</span>
              <b>{t.device}</b>
              <small>{t.interface || (t.nat?.length ? "NAT" : "zone policy")}</small>
              {t.path_index && <small>経路 {t.path_index} · {t.path_result}</small>}
            </div>
            <div className="trace-rule">
              <FileCode2 />
              <div>
                <b>
                  {t.policy}{t.sequence != null ? ` / Rule ${t.sequence}` : ""}
                </b>
                <code>{t.trace?.raw_config || t.service}</code>
                {t.reason && <small>{t.service}: {t.reason}</small>}
                {!!t.nat?.length && <NatEvidence effects={t.nat} preview={t.preview} />}
                {t.route && <small>経路: {t.route}{t.next_hop ? ` · next-hop: ${t.next_hop}` : ""}</small>}
                <small>
                  {t.trace && `${t.trace.source_file}:${t.trace.line_start}`}
                </small>
              </div>
            </div>
            <Status value={t.result || (t.action === "permit" ? "ALLOW" : ["deny", "reject", "restrict"].includes(t.action) ? "DENY" : "UNKNOWN")} />
          </div>
        ))
      ) : (
        <div className="no-trace">
          <CircleHelp />
          <p>一致するルールがありません</p>
        </div>
      )}
    </aside>
  );
}
