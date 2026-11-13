import { PolicyRules } from "./components/PolicyRules";
import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Braces,
  Check,
  CircleHelp,
  Clock3,
  Database,
  Filter,
  GitCompareArrows,
  LayoutGrid,
  Menu,
  Moon,
  Sun,
  Network,
  Plus,
  RefreshCw,
  Route,
  Server,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { ImportDialog } from "./components/ImportDialog";
import { Detail, Empty, Matrix } from "./components/Matrix";
import { useTheme } from "./hooks/useTheme";
import { useAppData } from "./hooks/useAppData";
import { Devices, DeviceDetailDrawer } from "./pages/Devices";
import { Capabilities, Debug } from "./pages/Diagnostics";
import { Policies } from "./pages/Policies";
import { Snapshots } from "./pages/Snapshots";
import { SnapshotDiff } from "./pages/SnapshotDiff";
import { TopologyView } from "./pages/TopologyView";
import type { Cell, Device } from "./types";

const nav = [
  ["matrix", "ポリシーマトリクス", LayoutGrid],
  ["topology", "Topology / Path", Route],
  ["diff", "Snapshot Diff", GitCompareArrows],
  ["snapshots", "Snapshots", Database],
  ["policies", "ポリシー", ShieldCheck],
  ["devices", "デバイス", Server],
  ["debug", "Parser Debug", Braces],
  ["capabilities", "対応状況", Activity],
] as const;

export default function App() {
  const { theme, toggleTheme } = useTheme();
  const [page, setPage] = useState("matrix");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    let saved = null;
    try { saved = localStorage.getItem("netpolicy-sidebar-collapsed"); } catch {}
    return saved === null
      ? window.matchMedia("(max-width: 900px)").matches
      : saved === "1";
  });
  const {
    matrix, devices, policies, capabilities, debug, snapshots, loading,
    protocol, setProtocol, port, setPort, ipVersion, setIpVersion, error, refresh, loadSample, revision, debugLoading, snapshotId, selectSnapshot, snapshotLoading,
  } = useAppData(page);
  const [visibleCells, setVisibleCells] = useState<Cell[]>([]);
  const [selected, setSelected] = useState<Cell | null>(null);
  useEffect(() => setSelected(null), [matrix, protocol, port, ipVersion]);
  const [selectedDevice, setSelectedDevice] = useState<Device | null>(null);
  useEffect(() => setSelectedDevice(null), [revision]);
  const [dialog, setDialog] = useState(false);
  useEffect(() => {
    try {
      localStorage.setItem("netpolicy-sidebar-collapsed", sidebarCollapsed ? "1" : "0");
    } catch {}
  }, [sidebarCollapsed]);
  const title = nav.find((n) => n[0] === page)?.[1];
  const stats = useMemo(
    () => ({
      allow: visibleCells.filter((c) => c.result === "ALLOW").length,
      deny: visibleCells.filter((c) => c.result === "DENY").length,
      unknown: visibleCells.filter((c) => c.result === "UNKNOWN").length,
    }),
    [visibleCells],
  );
  return (
    <div className={`app ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      <aside className="sidebar" id="main-sidebar">
        <div className="brand">
          <div>
            <Network />
          </div>
          <span>
            <b>NetPolicy</b>
            <small>LENS</small>
          </span>
        </div>
        <nav aria-label="メインナビゲーション">
          {nav.map(([id, label, Icon]) => (
            <button
              aria-current={page === id ? "page" : undefined}
              title={sidebarCollapsed ? label : undefined}
              className={page === id ? "active" : ""}
              onClick={() => setPage(id)}
              key={id}
            >
              <Icon />
              {label}
              {id === "debug" && <span className="beta">JSON</span>}
            </button>
          ))}
        </nav>
        <div className="side-foot">
          <span>
            <Wifi />
            ローカル解析
          </span>
          <small>Configは外部送信されません</small>
          <div className="version">
            v0.1.0 <i /> MVP
          </div>
        </div>
      </aside>
      <main>
        <header className="app-header">
          <div className="header-leading">
            <button
              className="sidebar-toggle icon"
              aria-controls="main-sidebar"
              aria-expanded={!sidebarCollapsed}
              aria-label={sidebarCollapsed ? "メニューを開く" : "メニューを畳む"}
              title={sidebarCollapsed ? "メニューを開く" : "メニューを畳む"}
              onClick={() => setSidebarCollapsed((value) => !value)}
            >
              <Menu />
            </button>
            <div className="header-title">
              <small>NETWORK ANALYSIS</small>
              <h1>{title}</h1>
            </div>
          </div>
          <div className="header-actions">
            <button className="icon" role="switch" aria-checked={theme === "dark"}
              aria-label="ダークモード" title={theme === "dark" ? "ライトモードに切り替え" : "ダークモードに切り替え"}
              onClick={toggleTheme}>
              {theme === "dark" ? <Sun /> : <Moon />}
            </button>
            <button
              onClick={() => refresh()}
              className="icon"
              aria-label="データを再読み込み"
              title="再読み込み"
            >
              <RefreshCw />
            </button>
            <button className="primary" aria-label="Config Import" onClick={() => setDialog(true)}>
              <Plus />
              <span>Config Import</span>
            </button>
          </div>
        </header>
        {!!snapshots.length && <div className="snapshot-selector">
          <label htmlFor="active-snapshot">解析対象Snapshot</label>
          <select id="active-snapshot" aria-label="解析対象Snapshot" value={snapshotId}
            onChange={event => void selectSnapshot(event.target.value)}>
            {snapshots.map(snapshot => <option key={snapshot.id} value={snapshot.id}>{snapshot.name} · {new Date(snapshot.created_at).toLocaleString()}</option>)}
          </select>
          <button onClick={() => setPage("snapshots")}>履歴を管理</button>
        </div>}
        {error && (
          <div className="diff-note error" role="alert">
            <AlertTriangle />
            データを読み込めませんでした: {error}
          </div>
        )}
        {page === "matrix" && (
          <>
            <div className="overview">
              <div>
                <span>Segments</span>
                <b>{matrix.segments.length}</b>
                <Network />
              </div>
              <div>
                <span>許可（表示範囲）</span>
                <b>{stats.allow}</b>
                <Check />
              </div>
              <div>
                <span>拒否（表示範囲）</span>
                <b>{stats.deny}</b>
                <ShieldCheck />
              </div>
              <div>
                <span>要確認（表示範囲）</span>
                <b>{stats.unknown}</b>
                <CircleHelp />
              </div>
            </div>
            <div className="matrix-tools">
              <div>
                <Filter />
                <b>通信条件</b>
              </div>
              <label>
                Protocol
                <select
                  aria-label="プロトコル"
                  value={protocol}
                  onChange={(e) => { setProtocol(e.target.value); if (["icmp", "icmpv6"].includes(e.target.value)) setPort(""); }}
                >
                  <option value="">ALL</option>
                  <option>tcp</option>
                  <option>udp</option>
                  <option>icmp</option>
                  <option>icmpv6</option>
                </select>
              </label>
              <label>
                Port
                <input
                  aria-label="ポート"
                  disabled={["icmp", "icmpv6"].includes(protocol)}
                  inputMode="numeric"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  placeholder="any"
                />
              </label>
              <label>IP family
                <select aria-label="Matrix IP family" value={ipVersion} onChange={e => setIpVersion(e.target.value)}>
                  <option value="">自動</option><option value="4">IPv4</option><option value="6">IPv6</option>
                </select>
              </label>
              <span className="snapshot">
                <Clock3 />
                {snapshots.find(s => s.id === matrix.snapshot_id)?.name || (matrix.snapshot_id ? "Snapshot" : "No snapshot")}
              </span>
            </div>
            {loading ? (
              <div className="loading">
                <RefreshCw className="spin" />
                解析結果を読み込み中
              </div>
            ) : error ? null : matrix.segments.length ? (
              <Matrix data={matrix} onCell={setSelected} onVisibleCells={setVisibleCells} />
            ) : (
              <Empty load={loadSample} />
            )}
          </>
        )}
        {(page === "matrix" || page === "topology") && !snapshotLoading && !loading && !error && (
          <PolicyRules key={`${revision}:${snapshotId}:${page}`} items={policies} />
        )}
        {page === "topology" && !snapshotLoading && <TopologyView key={`${revision}:${snapshotId}`} snapshotId={snapshotId} />}
        {page === "diff" && <SnapshotDiff key={`${revision}:${snapshots[0]?.id}`} snapshots={snapshots} />}{" "}
        {page === "snapshots" && <Snapshots items={snapshots} selected={snapshotId} select={selectSnapshot} refresh={() => refresh()} />}
        {page === "policies" && <Policies items={policies} />}{" "}
        {page === "devices" && (
          <Devices items={devices} onSelect={setSelectedDevice} />
        )}{" "}
        {page === "capabilities" && <Capabilities items={capabilities} />}{" "}
        {page === "debug" && ((debugLoading || snapshotLoading) ? <div className="loading" role="status">解析情報を読み込み中</div> : error ? null : <Debug key={revision} data={debug} />)}
        <footer className="main-footer">
          <span>
            <Database />
            SQLite snapshot
          </span>
          <span>
            <GitCompareArrows />
            Snapshot diff active
          </span>
          <span>
            <Route />
            Multi-hop path analysis
          </span>
        </footer>
      </main>
      {selected && (
        <>
          <div className="shade" onClick={() => setSelected(null)} />
          <Detail
            cell={selected}
            segments={matrix.segments}
            close={() => setSelected(null)}
          />
        </>
      )}
      {selectedDevice && (
        <>
          <div className="shade" onClick={() => setSelectedDevice(null)} />
          <DeviceDetailDrawer
            device={selectedDevice}
            snapshotId={snapshotId}
            close={() => setSelectedDevice(null)}
          />
        </>
      )}
      {dialog && (
        <ImportDialog
          close={() => setDialog(false)}
          done={() => {
            setDialog(false);
            refresh("");
          }}
        />
      )}
    </div>
  );
}
