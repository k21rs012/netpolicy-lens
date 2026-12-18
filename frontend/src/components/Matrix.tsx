import { ChevronRight, CircleHelp, Network, Search, Zap } from "lucide-react";
import { MatrixFilters } from "./MatrixFilters";
import { useMatrix } from "../hooks/useMatrix";
import { Status } from "./Status";
import type { Cell, Device, MatrixData, Result } from "../types";


export function Empty({ load }: { load: () => void }) {
  return (
    <div className="empty">
      <div className="empty-visual">
        <Network />
        <i />
        <i />
        <i />
      </div>
      <h2>まだネットワークがありません</h2>
      <p>
        サンプル構成を読み込むか、実機の設定ファイルをアップロードしてください。
      </p>
      <button className="primary" onClick={load}>
        <Zap />
        サンプルで始める
      </button>
    </div>
  );
}

export function Matrix({
  data,
  devices,
  onCell,
  onVisibleCells,
}: {
  data: MatrixData;
  devices: Device[];
  onCell: (c: Cell) => void;
  onVisibleCells?: (cells: Cell[]) => void;
}) {
  const model = useMatrix(data, devices, onVisibleCells);
  const {
    segments, pageSize, srcPage, dstPage, sources, destinations, lastPage, setSourcePage,
    setDestinationPage, current, pageError, requestKey, setRetry, cellByPair, deviceById,
    result, clear,
  } = model;
  return (
    <>
      <div className="matrix-scope" role="note">
        <CircleHelp aria-hidden="true" />
        <div>
          <strong>{data.evaluation === "path" ? `通信条件を評価中${data.ip_version ? ` / IPv${data.ip_version}` : ""}` : "設定ルールの概要"}</strong>
          <p>{data.evaluation === "path"
            ? "Path traceと同じ経路・Policy・NAT解析です。Segment全体・新規通信として評価します。Protocol未指定の場合はTCP・UDP・SCTPの結果を集約します。"
            : "表示サービスは経路全体の通信保証ではありません。Protocol・Port・IP familyのいずれかを指定すると、Path traceと同じ条件評価に切り替わります。"}</p>
        </div>
      </div>
      <MatrixFilters model={model} devices={devices} data={data} />
      {segments.length > pageSize && (
        <nav className="matrix-pagination" aria-label="Matrixの表示範囲">
          <div><span>送信元 {srcPage * pageSize + 1}–{srcPage * pageSize + sources.length} / {segments.length}</span>
            <button disabled={!srcPage} onClick={() => setSourcePage(srcPage - 1)} aria-label="送信元の前のページ">前へ</button>
            <button disabled={srcPage >= lastPage} onClick={() => setSourcePage(srcPage + 1)} aria-label="送信元の次のページ">次へ</button></div>
          <div><span>宛先 {dstPage * pageSize + 1}–{dstPage * pageSize + destinations.length} / {segments.length}</span>
            <button disabled={!dstPage} onClick={() => setDestinationPage(dstPage - 1)} aria-label="宛先の前のページ">前へ</button>
            <button disabled={dstPage >= lastPage} onClick={() => setDestinationPage(dstPage + 1)} aria-label="宛先の次のページ">次へ</button></div>
          <small>25 × 25件ずつ解析します。判定結果の絞り込み・集計は表示範囲が対象です。</small>
        </nav>
      )}
      {segments.length && !current ? (
        pageError?.key === requestKey ? <div role="alert" className="matrix-page-message">{pageError.message}<button onClick={() => setRetry(value => value + 1)}>再試行</button></div>
          : <div role="status" className="matrix-page-message">表示範囲を解析中</div>
      ) : segments.length ? (
        <div className="matrix-wrap">
          <table className="matrix">
            <thead>
              <tr>
                <th className="corner">
                  送信元 <ChevronRight /> 宛先
                </th>
                {destinations.map((s) => (
                  <th key={s.id}>
                    <span>{s.name}</span>
                    <small>
                      {deviceById[s.device]?.site
                        ? `${deviceById[s.device].site} · `
                        : ""}
                      {s.device} · {s.type.toUpperCase()}
                    </small>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {sources.map((src) => (
                <tr key={src.id}>
                  <th>
                    <span>{src.name}</span>
                    <small>
                      {src.device} · {src.networks[0] || "no subnet"}
                    </small>
                  </th>
                  {destinations.map((dst) => {
                    const found = cellByPair.get(JSON.stringify([src.id, dst.id]));
                    const c = found && (!result || found.result === result) ? found : undefined;
                    return (
                      <td key={dst.id}>
                        {c ? (
                          <button
                            className={`cell ${c.result.toLowerCase()}`}
                            onClick={() => onCell(c)}
                            title={`${src.name} (${src.device}) → ${dst.name} (${dst.device})`}
                          >
                            <Status value={c.result} compact />
                            <small>{c.allowed[0] || c.denied[0] || ""}</small>
                          </button>
                        ) : (
                          <span className="filtered-cell">—</span>
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
          <div className="legend">
            {(
              [
                "ALLOW",
                "DENY",
                "PARTIAL",
                "UNKNOWN",
                "SAME_SEGMENT",
                "NO_ROUTE",
              ] as Result[]
            ).map((x) => (
              <Status key={x} value={x} />
            ))}
          </div>
        </div>
      ) : (
        <div className="matrix-no-results">
          <Search />
          条件に一致するSegmentがありません
          <button onClick={clear}>条件をクリア</button>
        </div>
      )}
    </>
  );
}
