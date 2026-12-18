import {
  AlertTriangle, ChevronDown, CircleHelp, LayoutGrid, Network,
  RefreshCw, Route, Wifi,
} from "lucide-react";

import { usePathAnalysis } from "../hooks/usePathAnalysis";
import { TopologyGraph } from "../components/TopologyGraph";
import { PathForm } from "../components/PathForm";
import { PathResults } from "../components/PathResults";


export function TopologyView({ snapshotId = "" }: { snapshotId?: string }) {
  const model = usePathAnalysis(snapshotId);
  const { data, result, error, pathIndex, setPathIndex } = model;
  if (!data)
    return error ? (
      <div className="empty error-state" role="alert">
        <AlertTriangle />
        <h2>Topologyを読み込めませんでした</h2>
        <p>{error}</p>
      </div>
    ) : (
      <div className="loading">
        <RefreshCw className="spin" />
        Topologyを生成中
      </div>
    );
  const selectedPath = result?.paths?.[pathIndex] ?? result;
  const segments = data.nodes.filter((n) => n.type === "segment");
  const nodeById = Object.fromEntries(data.nodes.map((n) => [n.id, n]));
  return (
    <div className="topology-page">
      <div className="topology-summary">
        <article>
          <Network />
          <span>
            Devices<b>{data.summary.devices}</b>
          </span>
        </article>
        <article>
          <LayoutGrid />
          <span>
            Segments<b>{data.summary.segments}</b>
          </span>
        </article>
        <article>
          <Wifi />
          <span>
            推定リンク<b>{data.summary.adjacencies}</b>
          </span>
        </article>
        <div>
          <b>Topology confidence</b>
          <p>同一サブネットの機器間リンクは設定情報からの推定です。</p>
        </div>
      </div>
      <TopologyGraph data={data} path={selectedPath?.path} />
      <section className="path-panel">
        <div className="section-head">
          <div>
            <small>END-TO-END REACHABILITY</small>
            <h2>Path trace</h2>
          </div>
          <Route />
        </div>
        <PathForm model={model} segments={segments} />
        {error && (
          <div className="diff-note error">
            <AlertTriangle />
            {error}
          </div>
        )}
        {result && <PathResults result={result} pathIndex={pathIndex} onSelectPath={setPathIndex} nodeById={nodeById} />}
        <details className="path-help">
          <summary><CircleHelp /><span>NATと解析範囲について</span><ChevronDown className="path-help-chevron" /></summary>
          <div className="path-help-content">
            <p>NATを使う場合は、変換前の宛先Segment・IPを指定してください。対応するNATは変換後のIP・portで経路と後続機器を評価し、実際の到達先を表示します。</p>
            <p>複数経路は候補ごとに評価します。全候補が許可ならALLOW、判定が混在する場合や探索上限に達した場合はPARTIALです。変換先や処理順が不明なNATもPARTIALになります。動的ルーティング、物理配線、実際の稼働状態は評価対象外です。</p>
          </div>
        </details>
      </section>
    </div>
  );
}
