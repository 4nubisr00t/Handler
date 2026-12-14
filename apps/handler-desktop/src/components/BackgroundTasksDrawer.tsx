import React, { useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  Bot,
  Box,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  ExternalLink,
  Loader2,
  PanelRightClose,
  Play,
  Plus,
  RefreshCw,
  Square,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import {
  getBackgroundTaskOutput,
  startRunBackgroundTask,
} from "../api/bridge";
import type { RunRecord } from "../types/handler";

export interface BackgroundTaskItem {
  id: string;
  runId?: string;
  title: string;
  target: string;
  workspacePath: string;
  kind?: "shell" | "subagent" | "mcp" | "docker" | string;
  command?: string;
  status: "running" | "stopping" | "completed" | "aborted" | "error" | "unknown";
  modelProfile?: string;
  createdAt?: string;
  preview?: string;
  logPath?: string | null;
  exitCode?: number | null;
  lastConfirmedAt?: number | null;
  terminationReason?: string | null;
  elapsedMs?: number;
  run?: RunRecord;
}

interface BackgroundTasksDrawerProps {
  open: boolean;
  onClose: () => void;
  tasks: BackgroundTaskItem[];
  onOpenTask: (item: BackgroundTaskItem) => void;
  onCancelTask: (taskId: string) => void;
}

function formatRel(iso?: string): string {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "";
  const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
  return `${Math.floor(diff / 86400)}天前`;
}

function formatElapsed(ms?: number): string {
  if (!ms || ms <= 0) return "";
  if (ms < 1000) return `${ms}ms`;
  const secs = Math.round(ms / 1000);
  if (secs < 60) return `${secs}s`;
  return `${Math.floor(secs / 60)}m${secs % 60}s`;
}

function kindBadge(kind?: string): { label: string; cls: string; icon: React.ReactNode } {
  switch ((kind || "").toLowerCase()) {
    case "subagent":
      return {
        label: "子智能体",
        cls: "bg-violet-500/15 text-violet-300 border-violet-500/30",
        icon: <Bot className="w-2.5 h-2.5" />,
      };
    case "mcp":
      return {
        label: "MCP",
        cls: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
        icon: <Cpu className="w-2.5 h-2.5" />,
      };
    case "docker":
      return {
        label: "Docker",
        cls: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
        icon: <Box className="w-2.5 h-2.5" />,
      };
    default:
      return {
        label: "Shell",
        cls: "bg-sky-500/15 text-sky-300 border-sky-500/30",
        icon: <Terminal className="w-2.5 h-2.5" />,
      };
  }
}

export interface BackgroundTasksDockedPanelProps {
  runId?: string | null;
  workspacePath?: string;
  hostEnv?: string;
  tasks: BackgroundTaskItem[];
  onOpenTask: (item: BackgroundTaskItem) => void;
  onCancelTask: (taskId: string) => void;
  onRefresh?: () => void;
  onStatusToast?: (msg: string) => void;
}

/**
 * Per-conversation Docked Right-Panel view for Background Tasks.
 * Strictly scoped to the active conversation (runId), supporting multiple concurrent background tasks.
 */
export const BackgroundTasksDockedPanel: React.FC<BackgroundTasksDockedPanelProps> = ({
  runId,
  workspacePath,
  hostEnv,
  tasks,
  onOpenTask,
  onCancelTask,
  onRefresh,
  onStatusToast,
}) => {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [outputById, setOutputById] = useState<Record<string, string>>({});
  const [loadingOutputId, setLoadingOutputId] = useState<string | null>(null);
  const [launcherOpen, setLauncherOpen] = useState(false);
  const [cmdInput, setCmdInput] = useState("");
  const [titleInput, setTitleInput] = useState("");
  const [spawning, setSpawning] = useState(false);

  const { active, finished } = useMemo(() => {
    const a: BackgroundTaskItem[] = [];
    const f: BackgroundTaskItem[] = [];
    for (const t of tasks) {
      if (t.status === "running" || t.status === "stopping") a.push(t);
      else f.push(t);
    }
    return { active: a, finished: f };
  }, [tasks]);

  const loadTaskOutput = async (taskId: string, fallbackPreview?: string) => {
    setLoadingOutputId(taskId);
    try {
      const text = await getBackgroundTaskOutput(taskId);
      setOutputById((prev) => ({
        ...prev,
        [taskId]: text || fallbackPreview || "(暂无输出)",
      }));
    } catch {
      setOutputById((prev) => ({
        ...prev,
        [taskId]: fallbackPreview || "(暂无输出)",
      }));
    } finally {
      setLoadingOutputId(null);
    }
  };

  const toggleExpand = (t: BackgroundTaskItem) => {
    if (expandedId === t.id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(t.id);
    void loadTaskOutput(t.id, t.preview);
  };

  const handleStartManualTask = async (e: React.FormEvent) => {
    e.preventDefault();
    const cmd = cmdInput.trim();
    if (!cmd || !runId || !workspacePath) return;
    setSpawning(true);
    try {
      await startRunBackgroundTask({
        workspacePath,
        runId,
        hostEnv: hostEnv || "wsl_kali",
        title: titleInput.trim() || null,
        command: cmd,
      });
      setCmdInput("");
      setTitleInput("");
      setLauncherOpen(false);
      onRefresh?.();
      onStatusToast?.("已在当前对话启动后台任务");
    } catch (err) {
      onStatusToast?.(`启动后台任务失败: ${String(err)}`);
    } finally {
      setSpawning(false);
    }
  };

  return (
    <div className="h-full flex flex-col min-h-0">
      <div className="px-3.5 py-2 border-b border-[var(--border-subtle)] flex items-center justify-between gap-2 shrink-0">
        <div className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
          <Activity className="w-3.5 h-3.5 text-sky-400" />
          <span>当前对话后台任务 ({tasks.length})</span>
        </div>
        <div className="flex items-center gap-1.5">
          {active.length > 0 && (
            <span className="px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-300 font-mono text-[10px]">
              {active.length} 运行中
            </span>
          )}
          {runId && workspacePath && (
            <button
              type="button"
              onClick={() => setLauncherOpen((v) => !v)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-full bg-white/[0.06] hover:bg-white/[0.12] text-[10.5px] text-[var(--text-primary)] transition"
              title="在当前对话新增后台任务"
            >
              <Plus className="w-3 h-3" />
              <span>新增</span>
            </button>
          )}
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="p-1.5 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
              title="刷新当前对话后台任务"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {launcherOpen && runId && workspacePath && (
        <form
          onSubmit={(e) => void handleStartManualTask(e)}
          className="px-3.5 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 space-y-2 text-[11px] shrink-0"
        >
          <input
            value={titleInput}
            onChange={(e) => setTitleInput(e.target.value)}
            placeholder="任务名称（可选，如 ffuf 目录扫描）"
            className="w-full px-3 py-1.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-primary)] outline-none focus:border-sky-500/50"
          />
          <div className="flex items-center gap-1.5">
            <input
              value={cmdInput}
              onChange={(e) => setCmdInput(e.target.value)}
              placeholder="输入要在当前对话后台运行的命令..."
              className="flex-1 min-w-0 px-3 py-1.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none focus:border-sky-500/50"
            />
            <button
              type="submit"
              disabled={spawning || !cmdInput.trim()}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded-xl bg-sky-500/20 border border-sky-500/40 text-sky-200 hover:bg-sky-500/30 disabled:opacity-45 shrink-0 transition"
            >
              <Play className="w-3 h-3" />
              <span>启动</span>
            </button>
          </div>
        </form>
      )}

      <div className="flex-1 overflow-y-auto px-3.5 py-3.5 space-y-5 text-xs">
        <section className="space-y-2">
          <div className="text-[11px] font-medium text-[var(--text-muted)] flex items-center gap-1.5">
            <span>运行中</span>
            <span>·</span>
            <span className="font-mono">{active.length}</span>
          </div>
          {active.length === 0 ? (
            <div className="text-[11.5px] text-[var(--text-muted)] py-1">
              当前对话暂无运行中的后台任务（Agent 调用 `start_background_task`、委派子智能体或点击右上角「+ 新增」时可并行运行多个后台任务）
            </div>
          ) : (
            <div className="space-y-2">
              {active.map((t) => {
                const badge = kindBadge(t.kind);
                const isExp = expandedId === t.id;
                return (
                  <div
                    key={t.id}
                    className="p-2.5 rounded-2xl bg-[var(--bg-canvas)] border border-sky-500/30 space-y-1.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => toggleExpand(t)}
                        className="flex items-center gap-1.5 min-w-0 text-left group"
                      >
                        <Loader2 className="w-3.5 h-3.5 text-sky-400 animate-spin shrink-0" />
                        <span className="text-[12px] font-medium text-[var(--text-primary)] truncate group-hover:text-white">
                          {t.title}
                        </span>
                      </button>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => toggleExpand(t)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white/10 text-[10px] text-zinc-200 hover:bg-white/15 transition"
                        >
                          {isExp ? (
                            <ChevronDown className="w-3 h-3" />
                          ) : (
                            <ChevronRight className="w-3 h-3" />
                          )}
                          日志
                        </button>
                        <button
                          type="button"
                          disabled={t.status === "stopping"}
                          onClick={() => onCancelTask(t.id)}
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] transition ${
                            t.status === "stopping"
                              ? "bg-amber-500/15 text-amber-300 cursor-wait"
                              : "bg-rose-500/15 text-rose-300 hover:bg-rose-500/25"
                          }`}
                        >
                          <Square className="w-2.5 h-2.5 fill-current" />{" "}
                          {t.status === "stopping" ? "正在停止" : "停止"}
                        </button>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full border text-[9.5px] font-mono ${badge.cls}`}
                      >
                        {badge.icon}
                        {badge.label}
                      </span>
                      <span className="text-[10px] font-mono text-[var(--text-muted)]">
                        {t.id}
                      </span>
                      {t.elapsedMs ? (
                        <span className="text-[10px] font-mono text-sky-300/80">
                          {formatElapsed(t.elapsedMs)}
                        </span>
                      ) : null}
                    </div>
                    {(t.command || t.target) && (
                      <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                        $ {t.command || t.target}
                      </div>
                    )}
                    {!isExp && t.preview && (
                      <div className="px-2 py-1.5 rounded-xl bg-[#111113] border border-white/[0.06] font-mono text-[10px] text-zinc-400 line-clamp-2">
                        {t.preview}
                      </div>
                    )}
                    {isExp && (
                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[10px] text-[var(--text-muted)]">
                          <span>实时输出</span>
                          <button
                            type="button"
                            onClick={() => void loadTaskOutput(t.id, t.preview)}
                            className="inline-flex items-center gap-1 hover:text-[var(--text-primary)]"
                          >
                            <RefreshCw
                              className={`w-2.5 h-2.5 ${loadingOutputId === t.id ? "animate-spin" : ""}`}
                            />
                            刷新
                          </button>
                        </div>
                        <pre className="p-2 rounded-xl bg-[#0e0e10] border border-white/[0.08] font-mono text-[10px] text-zinc-300 max-h-48 overflow-auto whitespace-pre-wrap break-all">
                          {outputById[t.id] ?? t.preview ?? "正在执行..."}
                        </pre>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="space-y-2">
          <div className="text-[11px] font-medium text-[var(--text-muted)] flex items-center gap-1.5">
            <span>已结束</span>
            <span>·</span>
            <span className="font-mono">{finished.length}</span>
          </div>
          {finished.length === 0 ? (
            <div className="text-[11.5px] text-[var(--text-muted)] py-1">
              当前对话暂无已结束的后台任务记录
            </div>
          ) : (
            <div className="space-y-1.5">
              {finished.slice(0, 40).map((t) => {
                const badge = kindBadge(t.kind);
                const isExp = expandedId === t.id;
                return (
                  <div
                    key={t.id}
                    className="rounded-xl border border-transparent hover:border-[var(--border-subtle)] bg-white/[0.02] transition overflow-hidden"
                  >
                    <button
                      type="button"
                      onClick={() => toggleExpand(t)}
                      className="w-full flex items-center justify-between gap-2.5 px-2.5 py-2 hover:bg-white/[0.04] transition text-left group"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {t.status === "completed" ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        ) : t.status === "unknown" ? (
                          <Activity className="w-3.5 h-3.5 text-orange-400 shrink-0" />
                        ) : t.status === "aborted" || t.status === "error" ? (
                          <XCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        ) : (
                          <Terminal className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
                        )}
                        <div className="min-w-0">
                          <div className="text-[12px] font-medium text-[var(--text-primary)] truncate group-hover:text-white">
                            {t.title}
                          </div>
                          <div className="flex items-center gap-1.5 text-[10px] font-mono text-[var(--text-muted)] truncate">
                            <span
                              className={`inline-flex items-center gap-0.5 px-1.5 py-0 rounded-full border text-[9px] ${badge.cls}`}
                            >
                              {badge.label}
                            </span>
                            {t.status === "unknown" && (
                              <span
                                className="px-1.5 py-0 rounded-full bg-orange-500/15 border border-orange-500/30 text-orange-300 text-[9px]"
                                title={
                                  t.lastConfirmedAt
                                    ? `最后确认时间: ${new Date(t.lastConfirmedAt * 1000).toLocaleString()}`
                                    : "未收到进程退出回执"
                                }
                              >
                                状态未知
                              </span>
                            )}
                            {t.elapsedMs ? <span>{formatElapsed(t.elapsedMs)}</span> : null}
                            <span>
                              exit={t.exitCode !== undefined && t.exitCode !== null ? t.exitCode : "未知"}
                            </span>
                          </div>
                        </div>
                      </div>
                      <span className="text-[10.5px] text-[var(--text-muted)] shrink-0">
                        {formatRel(t.createdAt)}
                      </span>
                    </button>
                    {isExp && (
                      <div className="px-2.5 pb-2.5 space-y-1.5">
                        {t.command && (
                          <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                            $ {t.command}
                          </div>
                        )}
                        <pre className="p-2 rounded-xl bg-[#0e0e10] border border-white/[0.08] font-mono text-[10px] text-zinc-300 max-h-48 overflow-auto whitespace-pre-wrap break-all">
                          {outputById[t.id] ?? t.preview ?? "(无输出)"}
                        </pre>
                        {t.logPath && (
                          <button
                            type="button"
                            onClick={() => onOpenTask(t)}
                            className="inline-flex items-center gap-1 text-[10px] text-sky-300 hover:underline"
                          >
                            <ExternalLink className="w-3 h-3" /> 打开日志文件
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};

export const BackgroundTasksDrawer: React.FC<BackgroundTasksDrawerProps> = ({
  open,
  onClose,
  tasks,
  onOpenTask,
  onCancelTask,
}) => {
  const { active, finished } = useMemo(() => {
    const a: BackgroundTaskItem[] = [];
    const f: BackgroundTaskItem[] = [];
    for (const t of tasks) {
      if (t.status === "running" || t.status === "stopping") a.push(t);
      else f.push(t);
    }
    return { active: a, finished: f };
  }, [tasks]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/45"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) onClose();
          }}
        >
          <motion.div
            initial={{ opacity: 0, x: 42, scale: 0.985 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            exit={{ opacity: 0, x: 42, scale: 0.985 }}
            transition={{
              delay: 0.03,
              type: "spring",
              stiffness: 380,
              damping: 26,
              mass: 0.85,
            }}
            className="w-full max-w-lg h-full bg-[#19191b] border-l border-[var(--border-strong)] shadow-2xl flex flex-col"
          >
            {/* Header */}
            <div className="px-3.5 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between gap-2 shrink-0">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs font-medium text-[var(--text-primary)]">
                <Activity className="w-3.5 h-3.5 text-sky-400" />
                <span>后台任务</span>
                <button
                  type="button"
                  onClick={onClose}
                  className="ml-1 p-0.5 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-white/10 transition"
                >
                  <X className="w-3 h-3" />
                </button>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="p-1.5 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
                title="收起面板"
              >
                <PanelRightClose className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto px-4 py-4 space-y-6 text-xs">
              {/* 活跃 · N */}
              <section className="space-y-2.5">
                <div className="text-[11.5px] font-medium text-[var(--text-muted)] flex items-center gap-1.5">
                  <span>活跃</span>
                  <span>·</span>
                  <span className="font-mono">{active.length}</span>
                </div>
                {active.length === 0 ? (
                  <div className="text-[12px] text-[var(--text-muted)] py-1">
                    当前没有运行中的后台任务
                  </div>
                ) : (
                  <div className="space-y-2">
                    {active.map((t) => (
                      <div
                        key={t.id}
                        className="p-3 rounded-2xl bg-[var(--bg-canvas)] border border-sky-500/30 space-y-2"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <Loader2 className="w-3.5 h-3.5 text-sky-400 animate-spin shrink-0" />
                            <span className="text-[12.5px] font-medium text-[var(--text-primary)] truncate">
                              {t.title}
                            </span>
                          </div>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              type="button"
                              onClick={() => {
                                onOpenTask(t);
                                onClose();
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-white/10 text-[10.5px] text-zinc-200 hover:bg-white/15 transition"
                            >
                              <ExternalLink className="w-3 h-3" /> 查看
                            </button>
                            <button
                              type="button"
                              onClick={() => onCancelTask(t.id)}
                              className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-rose-500/15 text-[10.5px] text-rose-300 hover:bg-rose-500/25 transition"
                            >
                              <Square className="w-2.5 h-2.5 fill-current" /> 停止
                            </button>
                          </div>
                        </div>
                        {t.target && (
                          <div className="text-[10.5px] font-mono text-[var(--text-muted)] truncate">
                            {t.target}
                          </div>
                        )}
                        {t.preview && (
                          <div className="px-2.5 py-1.5 rounded-xl bg-[#111113] border border-white/[0.06] font-mono text-[10.5px] text-zinc-400 line-clamp-2">
                            {t.preview}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* 已结束 · N */}
              <section className="space-y-2.5">
                <div className="text-[11.5px] font-medium text-[var(--text-muted)] flex items-center gap-1.5">
                  <span>已结束</span>
                  <span>·</span>
                  <span className="font-mono">{finished.length}</span>
                </div>
                {finished.length === 0 ? (
                  <div className="text-[12px] text-[var(--text-muted)] py-1">
                    暂无近期后台任务记录
                  </div>
                ) : (
                  <div className="space-y-1">
                    {finished.slice(0, 30).map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => {
                          onOpenTask(t);
                          onClose();
                        }}
                        className="w-full flex items-center justify-between gap-3 px-2.5 py-2.5 rounded-xl hover:bg-white/[0.05] transition text-left group"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {t.status === "completed" ? (
                            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                          ) : t.status === "aborted" || t.status === "error" ? (
                            <XCircle className="w-4 h-4 text-amber-400 shrink-0" />
                          ) : (
                            <Terminal className="w-4 h-4 text-zinc-400 shrink-0" />
                          )}
                          <div className="min-w-0">
                            <div className="text-[12.5px] font-medium text-[var(--text-primary)] truncate group-hover:text-white">
                              {t.title}
                            </div>
                            <div className="text-[10.5px] font-mono text-[var(--text-muted)] truncate">
                              {t.modelProfile || t.target || t.id}
                            </div>
                          </div>
                        </div>
                        <span className="text-[11px] text-[var(--text-muted)] shrink-0">
                          {formatRel(t.createdAt)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </section>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
};
