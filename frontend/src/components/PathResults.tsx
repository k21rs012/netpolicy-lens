import { AlertTriangle, ArrowRight, WifiOff } from "lucide-react";
import { Status } from "./Status";
import type { ReachabilityData, TopologyNode } from "../types";
import { ConfigLine, NatEvidence, packetSummary } from "./NatEvidence";

interface Props {
  result: ReachabilityData;
  pathIndex: number;
  onSelectPath: (index: number) => void;
  nodeById: Record<string, TopologyNode>;
}

export function PathResults({ result, pathIndex, onSelectPath, nodeById }: Props) {
  const selectedPath = result.paths?.[pathIndex] ?? result;
  return (
    <div className="path-result">
      {result.source_mode === "ingress" && <p className="path-summary">Sourceを入口とし、指定した送信元から通信が到着したと仮定しています。入口までの経路・送信元の実在・戻り通信は未確認です。</p>}
      {result.ingress_acl && <section className="ingress-acl-result" aria-label="入口ACLの判定">
        <div><strong>入口ACLのみの判定（NAT前）</strong><Status value={result.ingress_acl.result} /></div>
        <p>{result.ingress_acl.reason}</p>
        <small>受信ACLのルール順と条件を評価しています。下の経路全体の判定とは異なり、NAT・出口側・後続機器の許可を保証しません。</small>
        {result.ingress_acl.trace && <details><summary>一致した設定行</summary><pre>{result.ingress_acl.trace.raw_config}</pre><small>{result.ingress_acl.trace.source_file}:{result.ingress_acl.trace.line_start}</small></details>}
      </section>}
      {!!result.nat_preview?.length && (
        <section className="nat-preview" aria-label="NAT対象の確認">
          <strong>選択した出口でのNAT対象</strong>
          <NatEvidence effects={result.nat_preview} preview />
        </section>
      )}
      {(result.ingress_acl || !!result.nat_preview?.length) && <h3>経路全体の判定</h3>}
      <div className="path-verdict">
        <Status value={result.result} />
        <span>
          {result.protocol.toUpperCase()}
          {result.port != null ? ` / ${result.port}` : ""}
          {result.source_port != null ? ` / src:${result.source_port}` : ""}
          {result.ip_version ? ` / IPv${result.ip_version}` : ""}
          {result.icmp_type != null ? ` / type:${result.icmp_type}` : ""}
          {` / ${result.state}`}
          {result.assume_session ? " / session assumed" : ""}
        </span>
        <small>設定ベースの静的推定結果</small>
      </div>
      {result.flow && (
        <p>
          通信範囲: {result.flow.original.source_addresses.join(", ") || "不明"}
          {" → "}{result.flow.original.destination_addresses.join(", ") || "不明"}
        </p>
      )}
      {result.route_reason && <p className="path-summary">{result.route_reason}</p>}
      {result.paths_complete === false && (
        <p className="path-limit" role="status"><AlertTriangle />未評価の候補があるため、全経路の到達性は確定していません。</p>
      )}
      {!!result.paths?.length && result.paths.length > 1 && (
        <div className="path-options" role="group" aria-label="候補経路">
          {result.paths.map((path, index) => (
            <button type="button" key={index} aria-pressed={pathIndex === index}
              onClick={() => onSelectPath(index)} aria-label={`経路 ${index + 1}: ${path.result}`}>
              <span>経路 {index + 1}</span><Status value={path.result} />
              {!!path.destination_ranges?.length && <small>宛先: {path.destination_ranges.join(", ")}</small>}
              <small>{path.steps.map(step => nodeById[`device:${step.device}`]?.label || step.device).join(" → ") || "経路不明"}</small>
            </button>
          ))}
        </div>
      )}
      {!!result.paths?.length && result.paths.length > 1 && (
        <p className="path-selected">経路 {pathIndex + 1} の詳細 · {selectedPath.route_reason || "下記の機器・ルールを順に評価"}</p>
      )}
      {selectedPath.flow && selectedPath.steps.some(step => step.nat?.length) && (
        <p>最終通信: {packetSummary(selectedPath.flow.current)}</p>
      )}
      {selectedPath.path.length > 0 ? (
        <div className="path-chain">
          {selectedPath.path.map((id, i) => (
            <span key={`${id}:${i}`}>
              <b>{nodeById[id]?.label || id}</b>
              <small>
                {nodeById[id]?.type === "device"
                  ? "policy hop"
                  : "segment"}
              </small>
              {i < selectedPath.path.length - 1 && <ArrowRight />}
            </span>
          ))}
        </div>
      ) : (
        <div className="no-route">
          <WifiOff />
          <p>設定から到達可能な経路を構成できません。</p>
        </div>
      )}
      <div className="hop-list">
        {selectedPath.steps.map((step, i) => (
          <article key={`${step.device}:${i}`}>
            <span className="hop-number">{i + 1}</span>
            <div>
              <small>HOP {i + 1}</small>
              <h3>
                {nodeById[`device:${step.device}`]?.label || step.device}
              </h3>
              <p>
                {nodeById[`segment:${step.ingress}`]?.label} →{" "}
                {nodeById[`segment:${step.egress}`]?.label}
              </p>
            </div>
            <div className="hop-reason">
              <b>{step.reason}</b>
              {(step.route || !step.nat?.length) && (
                <small>route: {step.route || "connected/inferred"}{step.next_hop ? ` · next-hop: ${step.next_hop}` : ""}</small>
              )}
              {step.flow && !step.nat?.some(item => item.applied) && (
                <small>
                  評価アドレス: {step.flow.current.source_addresses.join(", ") || "不明"}
                  {" → "}{step.flow.current.destination_addresses.join(", ") || "不明"}
                </small>
              )}
              {!!step.nat?.length && <NatEvidence effects={step.nat} />}
              {step.chains && step.chains.length > 1 && !!step.nat?.length ? (
                <details className="hop-filters">
                  <summary>転送ACLの判定（{step.chains.length}件）</summary>
                  {step.chains.map((chain, index) => (
                    <div key={index}>
                      <b>{chain.chain} · {chain.result}</b>
                      {chain.trace ? <ConfigLine trace={chain.trace} /> : <small>{chain.reason}</small>}
                    </div>
                  ))}
                </details>
              ) : step.trace && <ConfigLine trace={step.trace} />}
            </div>
            <Status value={step.result} />
          </article>
        ))}
      </div>
    </div>
  );
}
