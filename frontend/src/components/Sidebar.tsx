import type { useSidebar } from "../hooks/useSidebar";
import { Activity, Braces, Database, GitCompareArrows, LayoutGrid, Network, Route, Server, ShieldCheck, Wifi } from "lucide-react";

export const nav = [
  ["matrix", "ポリシーマトリクス", LayoutGrid],
  ["topology", "Topology / Path", Route],
  ["diff", "Snapshot Diff", GitCompareArrows],
  ["snapshots", "Snapshots", Database],
  ["policies", "ポリシー", ShieldCheck],
  ["devices", "デバイス", Server],
  ["debug", "Parser Debug", Braces],
  ["capabilities", "対応状況", Activity],
] as const;

export function Sidebar({ page, setPage, sidebar }: {
  page: string;
  setPage: (page: string) => void;
  sidebar: ReturnType<typeof useSidebar>;
}) {
  return (
    <aside ref={sidebar.sidebarRef} className="sidebar" id="main-sidebar" inert={sidebar.mobile && !sidebar.open}>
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
            title={sidebar.collapsed ? label : undefined}
            className={page === id ? "active" : ""}
            onClick={() => {
              if (id !== page) window.scrollTo(0, 0);
              setPage(id);
              if (sidebar.open) sidebar.close();
            }}
            key={id}
          >
            <Icon />
            <span className="nav-label">{label}</span>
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
  );
}
