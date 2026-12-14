import React, { useEffect, useRef, useState } from "react";
import {
  Minus,
  PanelRightClose,
  PanelRightOpen,
  Square,
  Users,
  X,
} from "lucide-react";
import { HandlerLogo } from "./BrandIcons";
import { OverviewPopover } from "./OverviewPopover";
import {
  listPendingGates,
  listSubagents,
  windowClose,
  windowMinimize,
  windowToggleMaximize,
} from "../api/bridge";
import type { DrawerTab, OrchestrationGate, TeamRoomStatus } from "../types/handler";

export interface OpenTabItem {
  id: string;
  label: string;
  runId: string;
  workspacePath: string;
}

interface TitleBarProps {
  openTabs: OpenTabItem[];
  activeTabId: string | null;
  runningRunIds?: Set<string>;
  currentSubagentCount?: number;
  currentBackgroundTaskCount?: number;
  onSelectTab: (tab: OpenTabItem) => void;
  onCloseTab: (tabId: string) => void;
  rightDrawerOpen: boolean;
  onToggleRightDrawer: () => void;
  onOpenDrawerTab?: (tab: DrawerTab) => void;
  onOpenPlugins?: () => void;
  onOpenSubagents?: () => void;
  onOpenBackgroundTasks?: () => void;
  onStatusToast?: (msg: string) => void;
  teamStatus: TeamRoomStatus;
  gatewayListen: string;
  onOpenTeamModal: () => void;
  updateDownloadProgress?: { version: string; percent: number } | null;
}

export const TitleBar: React.FC<TitleBarProps> = ({
  openTabs,
  activeTabId,
  runningRunIds,
  currentSubagentCount,
  currentBackgroundTaskCount,
  onSelectTab,
  onCloseTab,
  rightDrawerOpen,
  onToggleRightDrawer,
  onOpenDrawerTab,
  onOpenPlugins,
  onOpenSubagents,
  onOpenBackgroundTasks,
  onStatusToast,
  teamStatus,
  gatewayListen,
  onOpenTeamModal,
  updateDownloadProgress,
}) => {
  const [isMax, setIsMax] = useState(false);
  const [overviewOpen, setOverviewOpen] = useState(false);
  const [pendingGates, setPendingGates] = useState<OrchestrationGate[]>([]);
  const [subagentCount, setSubagentCount] = useState(0);
  const overviewWrapRef = useRef<HTMLDivElement>(null);

  const activeRunId =
    openTabs.find((t) => t.id === activeTabId)?.runId ?? activeTabId ?? null;

  const refreshOverviewCounts = () => {
    if (!activeRunId) {
      setPendingGates([]);
      setSubagentCount(0);
      return;
    }
    const targetRid = activeRunId;
    void Promise.all([listPendingGates(targetRid), listSubagents(targetRid)])
      .then(([gates, subs]) => {
        setPendingGates(gates);
        setSubagentCount(subs.length);
      })
      .catch(() => {});
  };

  useEffect(() => {
    refreshOverviewCounts();
    const timer = window.setInterval(refreshOverviewCounts, 8000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeRunId]);

  useEffect(() => {
    const onDocDown = (e: MouseEvent) => {
      if (overviewWrapRef.current && !overviewWrapRef.current.contains(e.target as Node)) {
        setOverviewOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocDown);
    return () => document.removeEventListener("mousedown", onDocDown);
  }, []);

  const handleMaximize = async () => {
    const next = await windowToggleMaximize();
    setIsMax(next);
  };

  return (
    <header
      data-tauri-drag-region
      onDoubleClick={handleMaximize}
      className="app-drag-region h-9 shrink-0 flex items-center justify-between px-3 select-none border-b border-[var(--border-subtle)] bg-[var(--bg-rail)]"
    >
      {/* Left: Brand & Multi-task Tab Strip */}
      <div className="flex items-center gap-2 min-w-0 flex-1 overflow-hidden">
        <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] shrink-0 pr-2">
          <HandlerLogo size={18} />
          <span className="tracking-tight text-[var(--text-primary)] font-semibold">
            Handler
          </span>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-[var(--bg-card)] text-[var(--text-secondary)]">
            v0.6.5
          </span>
        </div>

        <div className="app-no-drag flex items-center gap-1 overflow-x-auto no-scrollbar">
          {openTabs.map((tab) => {
            const active = tab.id === activeTabId;
            const isLive = Boolean(runningRunIds?.has(tab.runId));
            return (
              <div
                key={tab.id}
                onClick={() => onSelectTab(tab)}
                className={`group flex items-center gap-1.5 px-3 py-1 rounded-full text-xs cursor-pointer transition max-w-[190px] ${
                  active
                    ? "bg-[var(--bg-canvas)] text-[var(--text-primary)] border border-[var(--border-subtle)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)] hover:text-[var(--text-primary)]"
                }`}
              >
                {isLive && (
                  <span
                    className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse shrink-0"
                    title="运行中"
                  />
                )}
                <span className="truncate">{tab.label}</span>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onCloseTab(tab.id);
                  }}
                  className="opacity-0 group-hover:opacity-100 p-0.5 rounded-full hover:bg-[var(--bg-popover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition"
                  title="关闭标签页"
                >
                  <X className="w-3 h-3" />
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* Right: Update Progress Pill + Team Pill + Overview Icon + Drawer Toggle + Native Window Buttons */}
      <div className="app-no-drag flex items-center gap-1.5 shrink-0">
        {updateDownloadProgress && (
          <span
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-sky-500/15 border border-sky-500/35 text-[11px] font-mono text-sky-300"
            title={`正在下载 ${updateDownloadProgress.version}`}
          >
            <span>↑ 正在下载... {updateDownloadProgress.percent}%</span>
          </span>
        )}

        <button
          type="button"
          onClick={onOpenTeamModal}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border transition ${
            teamStatus.active
              ? "bg-emerald-500/12 border-emerald-500/35 text-emerald-300"
              : "bg-[var(--bg-card)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          }`}
          title="LAN 团队协作房间状态"
        >
          <Users className="w-3 h-3" />
          {teamStatus.active ? (
            <span>
              {teamStatus.invite_code ? `Host · ${teamStatus.invite_code}` : "Peer"} ·{" "}
              {teamStatus.members.length} 在线
            </span>
          ) : (
            <span className="font-mono">{gatewayListen}</span>
          )}
        </button>

        {/* Minimalist Antigravity Overview Icon (Rounded Square with 3 Horizontal Lines) right next to Drawer Toggle */}
        <div ref={overviewWrapRef} className="relative flex items-center">
          <button
            type="button"
            onClick={() => {
              const next = !overviewOpen;
              setOverviewOpen(next);
              if (next) refreshOverviewCounts();
            }}
            className={`relative p-1.5 rounded-full transition ${
              overviewOpen
                ? "bg-[var(--bg-card)] text-[var(--text-primary)] border border-[var(--border-strong)]"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]"
            }`}
            title="Overview：审核 / Files / Terminal / Plugins / 后台任务"
          >
            <svg
              viewBox="0 0 18 18"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.6"
              strokeLinecap="round"
              strokeLinejoin="round"
              className="w-4 h-4"
            >
              <rect x="2.2" y="2.2" width="13.6" height="13.6" rx="3" />
              <line x1="5.4" y1="6.2" x2="12.6" y2="6.2" />
              <line x1="5.4" y1="9.1" x2="12.6" y2="9.1" />
              <line x1="5.4" y1="12" x2="9.6" y2="12" />
            </svg>
            {pendingGates.length > 0 && (
              <span className="absolute top-0.5 right-0.5 w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
            )}
          </button>

          <OverviewPopover
            open={overviewOpen}
            onClose={() => setOverviewOpen(false)}
            pendingGates={pendingGates}
            subagentCount={
              activeRunId
                ? (currentSubagentCount ?? subagentCount)
                : 0
            }
            backgroundTaskCount={
              activeRunId
                ? (currentBackgroundTaskCount ?? 0)
                : 0
            }
            onOpenDrawerTab={(t) => onOpenDrawerTab?.(t)}
            onOpenPlugins={() => onOpenPlugins?.()}
            onOpenSubagents={() => onOpenSubagents?.()}
            onOpenBackgroundTasks={() => onOpenBackgroundTasks?.()}
            onRefreshOverview={refreshOverviewCounts}
            onStatusToast={(m) => onStatusToast?.(m)}
          />
        </div>

        <button
          type="button"
          onClick={onToggleRightDrawer}
          className={`p-1.5 rounded-full transition ${
            rightDrawerOpen
              ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
              : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]"
          }`}
          title={rightDrawerOpen ? "收起右侧工作抽屉" : "展开右侧工作抽屉"}
        >
          {rightDrawerOpen ? (
            <PanelRightClose className="w-3.5 h-3.5" />
          ) : (
            <PanelRightOpen className="w-3.5 h-3.5" />
          )}
        </button>

        <div className="h-3.5 w-[1px] bg-[var(--border-subtle)] mx-0.5" />

        <button
          type="button"
          onClick={() => void windowMinimize()}
          className="p-1.5 rounded-md text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
          title="最小化"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          onClick={() => void handleMaximize()}
          className="p-1.5 rounded-md text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
          title={isMax ? "还原" : "最大化"}
        >
          <Square className="w-3 h-3" />
        </button>
        <button
          type="button"
          onClick={() => void windowClose()}
          className="p-1.5 rounded-md text-[var(--text-secondary)] hover:text-rose-200 hover:bg-rose-500/25 transition"
          title="关闭"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    </header>
  );
};
