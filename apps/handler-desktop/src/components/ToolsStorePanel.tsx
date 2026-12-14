import React, { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Box,
  Check,
  ChevronRight,
  Download,
  Loader2,
  Package,
  Plus,
  RefreshCw,
  Search,
  Terminal,
  Wrench,
  X,
} from "lucide-react";
import {
  installKaliToolPack,
  installSecurityTool,
  listKaliToolPacks,
  subscribeToolInstallProgress,
} from "../api/bridge";
import type {
  KaliToolPackDto,
  SecurityToolStatus,
  ToolInstallProgressEvent,
  WeaponScriptDto,
} from "../types/handler";
import { ToolBrandIcon } from "./BrandIcons";
import { CapsuleSelect } from "./CapsuleSelect";

const TOOL_CATEGORY_META: { id: string; label: string }[] = [
  { id: "all", label: "全部" },
  { id: "recon_asset", label: "资产测绘" },
  { id: "web_enum", label: "Web 枚举" },
  { id: "vuln_scan", label: "漏洞扫描" },
  { id: "auth_crypto", label: "密码认证" },
  { id: "pwn_binary", label: "二进制与 Pwn" },
  { id: "lateral_ad", label: "内网横向" },
  { id: "traffic_aux", label: "流量辅助" },
];

interface ToolsStorePanelProps {
  toolsList: SecurityToolStatus[];
  weaponsScripts: WeaponScriptDto[];
  probingTools: boolean;
  onRefreshTools: () => Promise<void>;
  onToolsUpdated: (tools: SecurityToolStatus[]) => void;
  onOpenAddToolModal: () => void;
  onInsertPrompt: (text: string) => void;
  onStatusToast: (msg: string) => void;
}

export const ToolsStorePanel: React.FC<ToolsStorePanelProps> = ({
  toolsList,
  weaponsScripts,
  probingTools,
  onRefreshTools,
  onToolsUpdated,
  onOpenAddToolModal,
  onInsertPrompt,
  onStatusToast,
}) => {
  const [toolCatFilter, setToolCatFilter] = useState<string>("all");
  const [toolKindFilter, setToolKindFilter] = useState<"all" | "ready" | "missing">("all");
  const [toolQuery, setToolQuery] = useState<string>("");
  const [packs, setPacks] = useState<KaliToolPackDto[]>([]);
  const [activePackId, setActivePackId] = useState<string | null>(null);
  const activePackIdRef = useRef<string | null>(null);
  const [checkedPackItems, setCheckedPackItems] = useState<Record<string, boolean>>({});
  const [installingId, setInstallingId] = useState<string | null>(null);
  const [progressMap, setProgressMap] = useState<Record<string, ToolInstallProgressEvent>>({});
  const [packLogLines, setPackLogLines] = useState<string[]>([]);

  const activePackModal = useMemo(
    () => (activePackId ? packs.find((p) => p.id === activePackId) ?? null : null),
    [packs, activePackId],
  );

  useEffect(() => {
    activePackIdRef.current = activePackId;
  }, [activePackId]);

  const reloadPacks = async () => {
    try {
      const p = await listKaliToolPacks();
      setPacks(p);
    } catch {
      // ignore in browser preview mode
    }
  };

  useEffect(() => {
    void reloadPacks();
  }, [toolsList]);

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    void subscribeToolInstallProgress((ev) => {
      setProgressMap((prev) => ({ ...prev, [ev.target_id]: ev }));
      if (activePackIdRef.current && ev.target_id === activePackIdRef.current && ev.line) {
        setPackLogLines((prev) => [...prev.slice(-80), ev.line]);
      }
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const wslAvailable = packs[0]?.wsl_available ?? true;

  const toolCategoryCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const t of toolsList) {
      m.set(t.category, (m.get(t.category) ?? 0) + 1);
    }
    return m;
  }, [toolsList]);

  const groupedTools = useMemo(() => {
    const q = toolQuery.trim().toLowerCase();
    const filtered = toolsList.filter((t) => {
      if (toolCatFilter !== "all" && t.category !== toolCatFilter) return false;
      if (toolKindFilter === "ready" && !t.installed) return false;
      if (toolKindFilter === "missing" && t.installed) return false;
      if (q) {
        const hay = `${t.id} ${t.name} ${t.binary} ${t.description} ${t.category_label}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const groups: { id: string; label: string; items: SecurityToolStatus[] }[] = [];
    for (const meta of TOOL_CATEGORY_META) {
      if (meta.id === "all") continue;
      const items = filtered.filter((t) => t.category === meta.id);
      if (items.length > 0) {
        groups.push({ id: meta.id, label: meta.label, items });
      }
    }
    return groups;
  }, [toolsList, toolCatFilter, toolKindFilter, toolQuery]);

  const openPackDialog = (pack: KaliToolPackDto) => {
    setActivePackId(pack.id);
    setPackLogLines([]);
    const nextChecked: Record<string, boolean> = {};
    for (const it of pack.items) {
      nextChecked[it.id] = !it.installed;
    }
    // If all already installed, select all for upgrade/reinstall convenience
    if (Object.values(nextChecked).every((v) => !v)) {
      for (const it of pack.items) nextChecked[it.id] = true;
    }
    setCheckedPackItems(nextChecked);
  };

  const handleInstallSingleTool = async (
    tool: SecurityToolStatus,
    channel?: "auto" | "docker_slot",
  ) => {
    setInstallingId(tool.id);
    try {
      const res = await installSecurityTool(tool.id, channel ?? "auto");
      onToolsUpdated(res.refreshed_tools);
      await reloadPacks();
      onStatusToast(res.message);
    } catch (err) {
      onStatusToast(`安装 ${tool.name} 失败: ${String(err)}`);
    } finally {
      setInstallingId(null);
    }
  };

  const handleInstallPack = async () => {
    if (!activePackModal) return;
    const selectedIds = Object.entries(checkedPackItems)
      .filter(([, v]) => v)
      .map(([k]) => k);
    if (selectedIds.length === 0) {
      onStatusToast("请至少勾选一个待安装工具");
      return;
    }
    setInstallingId(activePackModal.id);
    setPackLogLines([`准备安装「${activePackModal.name}」（共 ${selectedIds.length} 项）...`]);
    try {
      const res = await installKaliToolPack(activePackModal.id, selectedIds);
      onToolsUpdated(res.refreshed_tools);
      await reloadPacks();
      onStatusToast(res.message);
      if (res.log_tail) {
        setPackLogLines(res.log_tail.split("\n").slice(-40));
      }
    } catch (err) {
      onStatusToast(`套装安装失败: ${String(err)}`);
    } finally {
      setInstallingId(null);
    }
  };

  return (
    <div className="flex flex-col md:flex-row gap-5 items-start">
      {/* Left 7-Domain Sidebar Rail */}
      <aside className="w-full md:w-56 shrink-0 space-y-1 text-xs">
        <button
          type="button"
          onClick={() => setToolCatFilter("all")}
          className={`w-full flex items-center justify-between px-3.5 py-2 rounded-full transition ${
            toolCatFilter === "all"
              ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
              : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/50 hover:text-[var(--text-primary)]"
          }`}
        >
          <span className="flex items-center gap-2">
            <Wrench className="w-3.5 h-3.5" />
            <span>全部工具</span>
          </span>
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {toolsList.length}
          </span>
        </button>

        <div className="px-3.5 pt-3 pb-1 text-[10px] font-semibold text-[var(--text-muted)] uppercase tracking-wider">
          安全域
        </div>
        {TOOL_CATEGORY_META.filter((c) => c.id !== "all").map((c) => (
          <button
            key={c.id}
            type="button"
            onClick={() => setToolCatFilter(c.id)}
            className={`w-full flex items-center justify-between px-3.5 py-1.5 rounded-full transition ${
              toolCatFilter === c.id
                ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/50 hover:text-[var(--text-primary)]"
            }`}
          >
            <span className="truncate">{c.label}</span>
            <span className="font-mono text-[11px] text-[var(--text-muted)]">
              {toolCategoryCounts.get(c.id) ?? 0}
            </span>
          </button>
        ))}
      </aside>

      {/* Right Main Area */}
      <div className="flex-1 min-w-0 space-y-5">
        {/* Search & Filter Row */}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex items-center gap-2 px-4 py-2 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] flex-1 min-w-[220px] max-w-md">
            <Search className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
            <input
              value={toolQuery}
              onChange={(e) => setToolQuery(e.target.value)}
              placeholder="搜索软件与 Kali 工具..."
              className="flex-1 bg-transparent text-xs text-[var(--text-primary)] outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <CapsuleSelect
              size="xs"
              value={toolKindFilter}
              onChange={(v) => setToolKindFilter(v as "all" | "ready" | "missing")}
              options={[
                { value: "all", label: "全部状态" },
                { value: "ready", label: "仅显示已就绪" },
                { value: "missing", label: "仅显示未安装" },
              ]}
            />
            <button
              type="button"
              disabled={probingTools}
              onClick={() => void onRefreshTools()}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${probingTools ? "animate-spin" : ""}`} />
              <span>{probingTools ? "探测中..." : "刷新探针"}</span>
            </button>
            <button
              type="button"
              onClick={onOpenAddToolModal}
              className="inline-flex items-center gap-1 px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>自定义工具</span>
            </button>
          </div>
        </div>

        {/* Top Kali Scenario Tool Packs Strip (One-Click Batch Install) */}
        {packs.length > 0 && (
          <div className="p-3.5 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Package className="w-4 h-4 text-sky-400 shrink-0" />
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  Kali 场景工具包（一键批量安装）
                </span>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                    wslAvailable
                      ? "bg-emerald-500/12 border-emerald-500/30 text-emerald-300"
                      : "bg-amber-500/12 border-amber-500/30 text-amber-300"
                  }`}
                >
                  {wslAvailable ? "WSL Kali 就绪 · apt/go/pipx" : "无 WSL · winget / Docker 回退"}
                </span>
              </div>
              <span className="text-[11px] text-[var(--text-muted)]">
                点击套装查看勾选清单并流式安装
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
              {packs.map((pack) => {
                const isBusy = installingId === pack.id;
                const allReady = pack.installed_count >= pack.total_count && pack.total_count > 0;
                return (
                  <button
                    key={pack.id}
                    type="button"
                    onClick={() => openPackDialog(pack)}
                    className="p-3 rounded-xl bg-[var(--bg-canvas)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-left flex flex-col justify-between gap-2 transition"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-[12px] font-semibold text-[var(--text-primary)] truncate">
                          {pack.name}
                        </span>
                      </div>
                      <div className="text-[10px] text-[var(--text-muted)] line-clamp-2 leading-relaxed">
                        {pack.scenario}
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-1 text-[10px] font-mono">
                      <span
                        className={
                          allReady ? "text-emerald-300" : "text-sky-300"
                        }
                      >
                        {isBusy
                          ? "安装中..."
                          : `${pack.installed_count}/${pack.total_count} 就绪`}
                      </span>
                      <span className="text-[var(--text-muted)]">配置 ›</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Tool Store Cards */}
        {groupedTools.length === 0 ? (
          <div className="p-8 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-center text-xs text-[var(--text-muted)]">
            未匹配到工具，请切换分类或清除筛选条件。
          </div>
        ) : (
          groupedTools.map((grp) => (
            <section key={grp.id} className="space-y-2.5">
              <div className="flex items-center justify-between px-1">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    {grp.label}
                  </h3>
                  <span className="font-mono text-xs text-[var(--text-muted)]">
                    {grp.items.length}
                  </span>
                </div>
                {toolCatFilter === "all" && (
                  <button
                    type="button"
                    onClick={() => setToolCatFilter(grp.id)}
                    className="text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] inline-flex items-center gap-0.5"
                  >
                    查看全部 <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                {grp.items.map((tool) => {
                  const isInstalling = installingId === tool.id;
                  const prog = progressMap[tool.id];
                  return (
                    <div
                      key={tool.id}
                      className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] flex flex-col justify-between gap-3 transition"
                    >
                      <div className="space-y-2 min-w-0">
                        <div className="flex items-center gap-3">
                          <ToolBrandIcon id={tool.binary || tool.id} size={32} />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-1.5">
                              <div className="text-sm font-semibold text-[var(--text-primary)] truncate">
                                {tool.name}
                              </div>
                              <span className="px-1.5 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[9px] font-mono text-[var(--text-muted)] shrink-0">
                                {tool.exec_env}
                              </span>
                            </div>
                            <div className="text-[11px] font-mono text-[var(--text-muted)] truncate">
                              {tool.version || tool.binary}
                            </div>
                          </div>
                        </div>
                        <p className="text-[11px] text-[var(--text-secondary)] line-clamp-2 leading-relaxed">
                          {tool.description}
                        </p>
                      </div>

                      {isInstalling && prog && (
                        <div className="space-y-1">
                          <div className="h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                            <div
                              className="h-full bg-sky-400 transition-all duration-300"
                              style={{ width: `${Math.max(12, prog.percent)}%` }}
                            />
                          </div>
                          <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                            {prog.line}
                          </div>
                        </div>
                      )}

                      <div className="flex items-center justify-between gap-2 pt-1 border-t border-[var(--border-subtle)]/50">
                        <span
                          className={`inline-flex items-center gap-1.5 text-[11px] ${
                            tool.installed ? "text-emerald-300" : "text-[var(--text-muted)]"
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              tool.installed ? "bg-emerald-400" : "bg-zinc-500"
                            }`}
                          />
                          <span>{tool.installed ? "已就绪" : "未安装"}</span>
                        </span>

                        {tool.installed ? (
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              title={`在终端/对话中快速调用 ${tool.binary}`}
                              onClick={() =>
                                onInsertPrompt(`在终端执行 \`${tool.binary} --help\` 并检查版本 `)
                              }
                              className="p-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                            >
                              <Terminal className="w-3 h-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                onInsertPrompt(`使用 ${tool.binary}: \`${tool.safe_args_template}\` `)
                              }
                              className="px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-primary)] transition"
                            >
                              使用
                            </button>
                          </div>
                        ) : (
                          <div className="flex items-center gap-1.5">
                            {!wslAvailable && (
                              <button
                                type="button"
                                disabled={isInstalling}
                                onClick={() => void handleInstallSingleTool(tool, "docker_slot")}
                                title="绑定至 Docker 容器槽位作为替代执行通道"
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[10px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                              >
                                <Box className="w-3 h-3" />
                                <span>容器槽位</span>
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={isInstalling}
                              onClick={() => void handleInstallSingleTool(tool, "auto")}
                              className="inline-flex items-center gap-1 px-3 py-1 rounded-full bg-[var(--bg-popover)] hover:bg-[var(--accent-primary)] hover:text-[var(--accent-fg)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--text-primary)] disabled:opacity-50 transition"
                            >
                              {isInstalling ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <Download className="w-3 h-3" />
                              )}
                              <span>{isInstalling ? "安装中" : "安装"}</span>
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          ))
        )}

        {weaponsScripts.length > 0 && (
          <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2.5">
            <div className="text-xs font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-emerald-400" />
              <span>Skill 附属武器脚本 ({weaponsScripts.length})</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
              {weaponsScripts.map((w) => (
                <button
                  key={w.path}
                  type="button"
                  onClick={() => onInsertPrompt(`执行武器脚本 \`${w.path}\` `)}
                  className="px-3.5 py-2 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] font-mono flex items-center justify-between gap-2 text-left"
                >
                  <span className="truncate text-[var(--text-primary)]">{w.name}</span>
                  <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                    {w.category}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Kali Scenario Tool Pack Checklist Modal */}
      <AnimatePresence>
        {activePackModal && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setActivePackId(null)}
            className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px] flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.94, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 6 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-[640px] max-h-[82vh] rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl flex flex-col overflow-hidden"
            >
              <div className="px-6 py-4 border-b border-[var(--border-subtle)] flex items-start justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Package className="w-4 h-4 text-sky-400" />
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                      {activePackModal.name}
                    </h3>
                    <span className="px-2 py-0.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[10px] font-mono text-[var(--text-secondary)]">
                      {activePackModal.badge}
                    </span>
                  </div>
                  <p className="text-xs text-[var(--text-secondary)]">
                    {activePackModal.description}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActivePackId(null)}
                  className="p-1.5 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="flex-1 overflow-y-auto p-5 space-y-4">
                <div className="space-y-2">
                  {activePackModal.items.map((item) => {
                    const checked = Boolean(checkedPackItems[item.id]);
                    return (
                      <label
                        key={item.id}
                        className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer hover:border-[var(--border-strong)] transition"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) =>
                              setCheckedPackItems((prev) => ({
                                ...prev,
                                [item.id]: e.target.checked,
                              }))
                            }
                            className="rounded accent-sky-400"
                          />
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-[var(--text-primary)] truncate">
                              {item.label}
                            </div>
                            <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                              {item.install_method}: {item.install_target}
                            </div>
                          </div>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-mono shrink-0 ${
                            item.installed
                              ? "bg-emerald-500/12 text-emerald-300"
                              : "bg-zinc-500/12 text-zinc-400"
                          }`}
                        >
                          {item.installed ? (
                            <span className="inline-flex items-center gap-1">
                              <Check className="w-2.5 h-2.5" /> 已就绪
                            </span>
                          ) : (
                            "待安装"
                          )}
                        </span>
                      </label>
                    );
                  })}
                </div>

                {packLogLines.length > 0 && (
                  <pre className="p-3 rounded-xl bg-[#111113] border border-[var(--border-subtle)] font-mono text-[10px] text-zinc-300 max-h-40 overflow-y-auto whitespace-pre-wrap">
                    {packLogLines.join("\n")}
                  </pre>
                )}
              </div>

              <div className="px-6 py-3.5 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 flex items-center justify-between gap-3">
                <span className="text-[11px] text-[var(--text-muted)]">
                  {activePackModal.wsl_available
                    ? "将通过 WSL Kali 异步流式安装并自动刷新探针"
                    : `未检测到 WSL，将回退至容器槽位 docker:${activePackModal.docker_fallback_slot}`}
                </span>
                <button
                  type="button"
                  disabled={installingId === activePackModal.id}
                  onClick={() => void handleInstallPack()}
                  className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-xs font-medium hover:opacity-90 disabled:opacity-50 transition"
                >
                  {installingId === activePackModal.id ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Download className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {installingId === activePackModal.id
                      ? "流式安装中..."
                      : activePackModal.wsl_available
                        ? "一键安装勾选工具"
                        : `绑定 docker:${activePackModal.docker_fallback_slot}`}
                  </span>
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};
