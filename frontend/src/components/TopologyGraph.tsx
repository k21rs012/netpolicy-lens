import { Network, Server } from "lucide-react";
import type { TopologyData } from "../types";

export function TopologyGraph({ data, path }: { data: TopologyData; path?: string[] }) {
  const segments = data.nodes.filter((n) => n.type === "segment");
  const devices = data.nodes.filter((n) => n.type === "device");
  const segmentPositions = Object.fromEntries(
    segments.map((n, i) => [n.id, { x: 90 + i * 150, y: 285 }]),
  );
  const positions: Record<string, { x: number; y: number }> = {
    ...segmentPositions,
  };
  devices.forEach((n, i) => {
    const owned = data.edges
      .filter((e) => e.type === "owns" && e.source === n.id)
      .map((e) => segmentPositions[e.target]?.x)
      .filter(Boolean);
    positions[n.id] = {
      x: owned.length
        ? owned.reduce((a, b) => a + b, 0) / owned.length
        : 90 + i * 170,
      y: 75,
    };
  });
  const width = Math.max(1040, segments.length * 150 + 30);
  const pathSet = new Set(path);
  return (
    <section className="topology-panel">
      <div className="section-head">
        <div>
          <small>CANONICAL TOPOLOGY</small>
          <h2>Network graph</h2>
        </div>
        <div className="topology-legend">
          <span>
            <i className="exact" />
            所有関係
          </span>
          <span>
            <i className="inferred" />
            推定接続
          </span>
        </div>
      </div>
      <div className="topology-canvas">
        <svg viewBox={`0 0 ${width} 390`} style={{ width, height: 390 }}>
          {data.edges.map((e) => {
            const a = positions[e.source],
              b = positions[e.target];
            if (!a || !b) return null;
            const active = pathSet.has(e.source) && pathSet.has(e.target);
            return (
              <g key={e.id}>
                <line
                  className={`${e.type} ${active ? "path-active" : ""}`}
                  x1={a.x}
                  y1={a.y}
                  x2={b.x}
                  y2={b.y}
                />
                {e.type === "adjacent" && (
                  <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 8}>
                    {e.label}
                  </text>
                )}
              </g>
            );
          })}
          {data.nodes.map((n) => {
            const p = positions[n.id];
            const active = pathSet.has(n.id);
            return (
              <g
                key={n.id}
                className={`topology-node ${n.type} ${active ? "path-active" : ""}`}
                transform={`translate(${p.x},${p.y})`}
              >
                <rect x={-62} y={-27} width={124} height={54} rx={8} />
                {n.type === "device" ? (
                  <Server x={-53} y={-9} />
                ) : (
                  <Network x={-53} y={-9} />
                )}
                <text className="node-label" x={-29} y={-4}>
                  {n.label.slice(0, 17)}
                </text>
                <text className="node-subtitle" x={-29} y={12}>
                  {n.subtitle.slice(0, 21)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </section>
  );
}
