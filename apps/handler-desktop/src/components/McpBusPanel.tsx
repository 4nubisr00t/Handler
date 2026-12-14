import React, { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  Box,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Database,
  Download,
  ExternalLink,
  FolderOpen,
  KeyRound,
  Loader2,
  Plus,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import {
  cveGetSettings,
  cveSetSettings,
  mcpBusGetState,
  mcpInstallDiscover,
  mcpLibraryDelete,
  mcpLibraryProbe,
  mcpLibrarySwitchDocker,
  mcpLibraryToggle,
  mcpLibraryUpdate,
  mcpPreflightDiscover,
  mcpRouterToggle,
} from "../api/bridge";
import type {
  CveSettingsDto,
  McpBusStateDto,
  McpDiscoverItemDto,
  McpLibraryItemDto,
  McpPreflightCheckDto,
} from "../types/handler";
import { McpBrandIcon } from "./BrandIcons";
import { CapsuleSelect } from "./CapsuleSelect";
import { CapsuleSwitch } from "./CapsuleSwitch";

interface McpBusPanelProps {
  egressLocked: boolean;
  onOpenAddCustomModal: () => void;
  onRefreshBootstrap: () => Promise<void>;
  onStatusToast: (msg: string) => void;
}

type DetailTabMode = "form" | "json";
type FormTransportKind = "stdio" | "streamable_http" | "sse" | "builtin_rust";

interface EnvRow {
  key: string;
  value: string;
}

/** Splits a shell-like command line (respecting double/single quotes & Windows backslashes). */
function parseCommandLine(input: string): { command: string; args: string[] } {
  const tokens: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) tokens.push(current);
  return {
    command: tokens[0] ?? "",
    args: tokens.slice(1),
  };
}

function formatCommandLine(command: string, args: string[]): string {
  const quoteIfNeeded = (tok: string) =>
    /\s/.test(tok) && !(tok.startsWith('"') && tok.endsWith('"'))
      ? `"${tok}"`
      : tok;
  return [command, ...args].filter(Boolean).map(quoteIfNeeded).join(" ");
}

function buildMcpJsonString(
  name: string,
  transport: FormTransportKind,
  commandOrUrl: string,
  args: string[],
  env: Record<string, string>,
  startupTimeout?: number | null,
): string {
  const serverKey = name.trim() || "mcp";
  const body: Record<string, unknown> =
    transport === "stdio" || transport === "builtin_rust"
      ? {
          type: transport === "builtin_rust" ? "builtin_rust" : "stdio",
          command: commandOrUrl,
          args,
          env,
        }
      : {
          type: transport === "sse" ? "sse" : "http",
          url: commandOrUrl,
          ...(Object.keys(env).length > 0 ? { env } : {}),
        };
  if (startupTimeout && startupTimeout !== 60) {
    body.startup_timeout_sec = startupTimeout;
  }
  return JSON.stringify({ mcpServers: { [serverKey]: body } }, null, 2);
}

export const McpBusPanel: React.FC<McpBusPanelProps> = ({
  egressLocked,
  onOpenAddCustomModal,
  onRefreshBootstrap,
  onStatusToast,
}) => {
  const [bus, setBus] = useState<McpBusStateDto | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({});
  const [probingId, setProbingId] = useState<string | null>(null);
  const [switchingDockerId, setSwitchingDockerId] = useState<string | null>(null);
  const [installingDiscoverId, setInstallingDiscoverId] = useState<string | null>(null);
  const [discoverDockerChoice, setDiscoverDockerChoice] = useState<Record<string, boolean>>({});
  const [showLogsDrawer, setShowLogsDrawer] = useState<boolean>(false);
  const [showCveKeys, setShowCveKeys] = useState<boolean>(false);
  const [copiedEndpoint, setCopiedEndpoint] = useState<boolean>(false);
  const [busyRouter, setBusyRouter] = useState<boolean>(false);
  const [dockerOfflineNotice, setDockerOfflineNotice] = useState<{
    item: McpLibraryItemDto;
    message: string;
  } | null>(null);

  // Centered Confirmation Modals
  const [confirmDisableRouter, setConfirmDisableRouter] = useState<boolean>(false);
  const [confirmDeleteItem, setConfirmDeleteItem] = useState<McpLibraryItemDto | null>(null);

  // Magpie-Style Detail / Edit Modal (Figure 5 & Figure 7)
  const [detailItem, setDetailItem] = useState<McpLibraryItemDto | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTabMode>("form");
  const [formName, setFormName] = useState("");
  const [formNotes, setFormNotes] = useState("");
  const [formTransport, setFormTransport] = useState<FormTransportKind>("stdio");
  const [formCommandLine, setFormCommandLine] = useState("");
  const [formUrl, setFormUrl] = useState("");
  const [formEnvRows, setFormEnvRows] = useState<EnvRow[]>([]);
  const [formTimeout, setFormTimeout] = useState<string>("");
  const [jsonDraft, setJsonDraft] = useState<string>("");
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [savingDetail, setSavingDetail] = useState<boolean>(false);

  // 3-Exit Pre-Flight Fallback Modal for Discover MCPs missing host app / runtime
  const [preflightModal, setPreflightModal] = useState<{
    item: McpDiscoverItemDto;
    check: McpPreflightCheckDto;
  } | null>(null);
  const [customHostPath, setCustomHostPath] = useState<string>("");

  // CVE API keys vault state
  const [cveSettings, setCveSettings] = useState<CveSettingsDto | null>(null);
  const [nvdKeyDraft, setNvdKeyDraft] = useState("");
  const [ghTokenDraft, setGhTokenDraft] = useState("");
  const [savingCve, setSavingCve] = useState(false);

  const reloadBus = useCallback(async () => {
    try {
      const [st, cve] = await Promise.all([mcpBusGetState(), cveGetSettings().catch(() => null)]);
      setBus(st);
      if (cve) setCveSettings(cve);
    } catch (err) {
      onStatusToast(`加载 MCP 总线失败: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [onStatusToast]);

  useEffect(() => {
    void reloadBus();
  }, [reloadBus]);

  const openDetailModal = (item: McpLibraryItemDto) => {
    setDetailItem(item);
    setDetailTab("form");
    setFormName(item.name);
    setFormNotes(item.notes || "");
    const normT: FormTransportKind =
      item.transport === "sse"
        ? "sse"
        : item.transport === "streamable_http" || item.transport === "http"
          ? "streamable_http"
          : item.transport === "builtin_rust"
            ? "builtin_rust"
            : "stdio";
    setFormTransport(normT);
    const cmdLine = formatCommandLine(item.command_or_url, item.args || []);
    setFormCommandLine(normT === "stdio" || normT === "builtin_rust" ? cmdLine : "");
    setFormUrl(normT === "sse" || normT === "streamable_http" ? item.command_or_url : "");
    const envEntries = Object.entries(item.env || {}).map(([key, value]) => ({ key, value }));
    setFormEnvRows(envEntries);
    const timeoutNum = item.startup_timeout_secs && item.startup_timeout_secs !== 60 ? String(item.startup_timeout_secs) : "";
    setFormTimeout(timeoutNum);
    setJsonDraft(
      buildMcpJsonString(
        item.name,
        normT,
        item.command_or_url,
        item.args || [],
        item.env || {},
        item.startup_timeout_secs,
      ),
    );
    setJsonError(null);
  };

  const envRowsToRecord = (rows: EnvRow[]): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const r of rows) {
      const k = r.key.trim();
      if (k) out[k] = r.value;
    }
    return out;
  };

  const switchDetailTab = (next: DetailTabMode) => {
    if (next === detailTab) return;
    if (next === "json") {
      const envObj = envRowsToRecord(formEnvRows);
      const parsedTimeout = formTimeout.trim() ? Number(formTimeout.trim()) : 60;
      if (formTransport === "stdio" || formTransport === "builtin_rust") {
        const { command, args } = parseCommandLine(formCommandLine);
        setJsonDraft(buildMcpJsonString(formName, formTransport, command, args, envObj, parsedTimeout));
      } else {
        setJsonDraft(buildMcpJsonString(formName, formTransport, formUrl.trim(), [], envObj, parsedTimeout));
      }
      setJsonError(null);
      setDetailTab("json");
      return;
    }
    // Switching JSON -> Form: parse JSON back into form fields if valid
    try {
      const parsed = JSON.parse(jsonDraft);
      const serversObj = parsed?.mcpServers ?? parsed;
      const firstKey = Object.keys(serversObj || {})[0];
      if (firstKey && typeof serversObj[firstKey] === "object") {
        const cfg = serversObj[firstKey];
        setFormName(firstKey);
        const t = String(cfg.type || (cfg.url ? "http" : "stdio")).toLowerCase();
        if (t === "sse") {
          setFormTransport("sse");
          setFormUrl(String(cfg.url || ""));
        } else if (t === "http" || t === "streamable_http") {
          setFormTransport("streamable_http");
          setFormUrl(String(cfg.url || ""));
        } else if (t === "builtin_rust") {
          setFormTransport("builtin_rust");
          setFormCommandLine(String(cfg.command || ""));
        } else {
          setFormTransport("stdio");
          const c = String(cfg.command || "");
          const a = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
          setFormCommandLine(formatCommandLine(c, a));
        }
        if (cfg.env && typeof cfg.env === "object") {
          setFormEnvRows(
            Object.entries(cfg.env).map(([key, value]) => ({
              key,
              value: String(value ?? ""),
            })),
          );
        }
        if (cfg.startup_timeout_sec || cfg.startupTimeout) {
          setFormTimeout(String(cfg.startup_timeout_sec ?? cfg.startupTimeout));
        }
      }
      setJsonError(null);
      setDetailTab("form");
    } catch (err) {
      setJsonError(`JSON 解析失败，请先修正语法：${String(err)}`);
    }
  };

  const handleSaveDetail = async () => {
    if (!detailItem) return;
    setSavingDetail(true);
    setJsonError(null);
    try {
      let nextName = formName.trim();
      let nextTransport: string = formTransport;
      let nextCmdOrUrl = "";
      let nextArgs: string[] = [];
      let nextEnv = envRowsToRecord(formEnvRows);
      let nextTimeout: number | null = formTimeout.trim()
        ? Math.max(5, parseInt(formTimeout.trim(), 10) || 60)
        : 60;

      if (detailTab === "json") {
        const parsed = JSON.parse(jsonDraft);
        const serversObj = parsed?.mcpServers ?? parsed;
        const firstKey = Object.keys(serversObj || {})[0];
        if (!firstKey || typeof serversObj[firstKey] !== "object") {
          throw new Error("JSON 需包含 mcpServers.<name> 对象");
        }
        const cfg = serversObj[firstKey];
        nextName = firstKey;
        const rawType = String(cfg.type || (cfg.url ? "http" : "stdio")).toLowerCase();
        nextTransport =
          rawType === "http"
            ? "streamable_http"
            : rawType === "sse"
              ? "sse"
              : rawType === "builtin_rust"
                ? "builtin_rust"
                : "stdio";
        if (nextTransport === "stdio" || nextTransport === "builtin_rust") {
          nextCmdOrUrl = String(cfg.command || "").trim();
          nextArgs = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
        } else {
          nextCmdOrUrl = String(cfg.url || "").trim();
          nextArgs = [];
        }
        nextEnv = {};
        if (cfg.env && typeof cfg.env === "object") {
          for (const [k, v] of Object.entries(cfg.env)) {
            if (k.trim()) nextEnv[k.trim()] = String(v ?? "");
          }
        }
        if (cfg.startup_timeout_sec || cfg.startupTimeout) {
          nextTimeout = Number(cfg.startup_timeout_sec ?? cfg.startupTimeout) || 60;
        }
      } else {
        if (formTransport === "stdio" || formTransport === "builtin_rust") {
          const parsedCmd = parseCommandLine(formCommandLine);
          nextCmdOrUrl = parsedCmd.command;
          nextArgs = parsedCmd.args;
        } else {
          nextCmdOrUrl = formUrl.trim();
          nextArgs = [];
        }
      }

      if (!nextName) throw new Error("名称不能为空");
      if (!nextCmdOrUrl) throw new Error("命令或 URL 不能为空");

      const updated = await mcpLibraryUpdate({
        id: detailItem.id,
        name: nextName,
        notes: formNotes,
        transport: nextTransport,
        command_or_url: nextCmdOrUrl,
        args: nextArgs,
        env: nextEnv,
        startup_timeout_secs: nextTimeout,
        host_app_path: detailItem.host_app_path ?? null,
        docker_image: detailItem.docker_image ?? null,
        runtime_mode: detailItem.runtime_mode ?? "native",
      });
      setBus(updated);
      await onRefreshBootstrap();
      setDetailItem(null);
      onStatusToast(`已保存 MCP「${nextName}」配置`);
    } catch (err) {
      const msg = String(err);
      if (detailTab === "json") setJsonError(msg);
      onStatusToast(`保存失败: ${msg}`);
    } finally {
      setSavingDetail(false);
    }
  };

  const handleSwitchDocker = async (
    item: McpLibraryItemDto,
    useDocker: boolean,
  ) => {
    setSwitchingDockerId(item.id);
    try {
      onStatusToast(
        useDocker
          ? `正在拉取 Docker 镜像 ${item.docker_image} 并连接 ${item.name}...`
          : `正在将 ${item.name} 切回原生/内置模式...`,
      );
      const updated = await mcpLibrarySwitchDocker(item.id, useDocker, true);
      setBus(updated);
      const refreshedItem = updated.library.find((x) => x.id === item.id);
      if (detailItem && detailItem.id === item.id && refreshedItem) {
        openDetailModal(refreshedItem);
      }
      setDockerOfflineNotice(null);
      await onRefreshBootstrap();
      onStatusToast(
        useDocker
          ? `已拉取并切换 ${item.name} 至 Docker 容器运行`
          : `已将 ${item.name} 切回原生/内置模式`,
      );
    } catch (err) {
      const msg = String(err);
      if (msg.includes("DOCKER_DAEMON_OFFLINE")) {
        setDockerOfflineNotice({ item, message: msg });
      }
      onStatusToast(`切换 Docker 失败: ${msg}`);
    } finally {
      setSwitchingDockerId(null);
    }
  };

  const handleCopyEndpoint = async () => {
    if (!bus) return;
    try {
      await navigator.clipboard.writeText(bus.router_http_endpoint);
      setCopiedEndpoint(true);
      setTimeout(() => setCopiedEndpoint(false), 1400);
    } catch {
      // ignore
    }
  };

  const handleToggleRouter = async (nextEnabled: boolean, modeOverride?: string) => {
    if (!nextEnabled && bus?.router_enabled && !confirmDisableRouter) {
      setConfirmDisableRouter(true);
      return;
    }
    setConfirmDisableRouter(false);
    setBusyRouter(true);
    try {
      const updated = await mcpRouterToggle(nextEnabled, modeOverride ?? bus?.router_mode ?? "global_write");
      setBus(updated);
      const rep = updated.last_restore_report;
      const restoreSummary = rep
        ? `（已恢复 ${rep.restored.length} / 冲突 ${rep.conflicts.length} / 失败 ${rep.failed.length}）`
        : "";
      onStatusToast(
        nextEnabled
          ? updated.wired_agents.length > 0
            ? `已开启 MCP 路由并写入 ${updated.wired_agents.join(", ")} 配置`
            : "已开启 MCP 路由（本地聚合端点已就绪）"
          : `已关闭 MCP 路由并执行外部配置恢复${restoreSummary}`,
      );
    } catch (err) {
      onStatusToast(`切换 MCP 路由失败: ${String(err)}`);
    } finally {
      setBusyRouter(false);
    }
  };

  const handleToggleLibraryItem = async (item: McpLibraryItemDto) => {
    try {
      const updated = await mcpLibraryToggle(item.id, !item.enabled);
      setBus(updated);
      onStatusToast(!item.enabled ? `已启用 ${item.name}` : `已停用 ${item.name}`);
    } catch (err) {
      onStatusToast(`切换 ${item.name} 失败: ${String(err)}`);
    }
  };

  const handleProbeItem = async (item: McpLibraryItemDto) => {
    setProbingId(item.id);
    try {
      const res = await mcpLibraryProbe(item.id);
      await reloadBus();
      if (res.tools.length > 0) {
        setExpandedTools((prev) => ({ ...prev, [item.id]: true }));
      }
      onStatusToast(
        `${item.name} 探测完成：${res.message}（${res.tool_count} 个工具，${res.latency_ms}ms）`,
      );
    } catch (err) {
      onStatusToast(`探测 ${item.name} 失败: ${String(err)}`);
    } finally {
      setProbingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDeleteItem) return;
    const target = confirmDeleteItem;
    setConfirmDeleteItem(null);
    if (detailItem?.id === target.id) setDetailItem(null);
    try {
      const updated = await mcpLibraryDelete(target.id);
      setBus(updated);
      await onRefreshBootstrap();
      onStatusToast(`已从资源库删除 ${target.name}`);
    } catch (err) {
      onStatusToast(`删除失败: ${String(err)}`);
    }
  };

  const handleClickAddDiscover = async (item: McpDiscoverItemDto) => {
    const useDocker = Boolean(discoverDockerChoice[item.id] && item.docker_image);
    setInstallingDiscoverId(item.id);
    try {
      if (useDocker) {
        onStatusToast(`正在拉取 Docker 镜像 ${item.docker_image} 并连接 ${item.name}...`);
        const updated = await mcpInstallDiscover({
          id: item.id,
          host_app_path: null,
          install_disabled: false,
          use_docker_variant: true,
        });
        setBus(updated);
        await onRefreshBootstrap();
        onStatusToast(`已拉取 Docker 镜像并添加 ${item.name}`);
        return;
      }

      const check = await mcpPreflightDiscover(item.id);
      if (!check.ready) {
        setCustomHostPath(check.detected_host_path || "");
        setPreflightModal({ item, check });
        setInstallingDiscoverId(null);
        return;
      }
      const updated = await mcpInstallDiscover({
        id: item.id,
        host_app_path: check.detected_host_path ?? null,
        install_disabled: false,
        use_docker_variant: false,
      });
      setBus(updated);
      await onRefreshBootstrap();
      onStatusToast(`已添加并点亮 ${item.name}（ARTEX 安全校验通过）`);
    } catch (err) {
      onStatusToast(`添加 ${item.name} 失败: ${String(err)}`);
    } finally {
      setInstallingDiscoverId(null);
    }
  };

  const handlePreflightInstall = async (installDisabled: boolean) => {
    if (!preflightModal) return;
    const { item } = preflightModal;
    setPreflightModal(null);
    setInstallingDiscoverId(item.id);
    try {
      const updated = await mcpInstallDiscover({
        id: item.id,
        host_app_path: customHostPath.trim() || null,
        install_disabled: installDisabled,
      });
      setBus(updated);
      await onRefreshBootstrap();
      onStatusToast(
        installDisabled
          ? `已将 ${item.name} 添加至资源库（默认关闭，装好本体后点击「探测」即可亮灯）`
          : `已按指定本体路径添加 ${item.name}`,
      );
    } catch (err) {
      onStatusToast(`添加 ${item.name} 失败: ${String(err)}`);
    } finally {
      setInstallingDiscoverId(null);
    }
  };

  const handleSaveCveKeys = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingCve(true);
    try {
      const updated = await cveSetSettings({
        enabled: cveSettings?.enabled ?? true,
        nvd_api_key: nvdKeyDraft.trim() || null,
        github_token: ghTokenDraft.trim() || null,
      });
      setCveSettings(updated);
      setNvdKeyDraft("");
      setGhTokenDraft("");
      onStatusToast("CVE API 密钥已加密保存至系统保险库");
    } catch (err) {
      onStatusToast(`保存失败: ${String(err)}`);
    } finally {
      setSavingCve(false);
    }
  };

  if (loading && !bus) {
    return (
      <div className="py-16 flex items-center justify-center gap-2 text-xs text-[var(--text-muted)]">
        <Loader2 className="w-4 h-4 animate-spin" />
        <span>正在初始化 MCP 路由与资源库...</span>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* ================= Section 1: MCP 路由 & MCP 调用日志 ================= */}
      <section className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2.5 flex-wrap">
              <span
                className={`w-2 h-2 rounded-full ${
                  bus?.router_enabled ? "bg-emerald-400" : "bg-zinc-500"
                }`}
              />
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                MCP 路由（Handler MCP Router）
              </h3>
              <span className="px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[10px] font-mono text-[var(--text-secondary)]">
                {bus?.router_enabled ? "已开启对外聚合" : "未开启"}
              </span>
              {egressLocked && (
                <span className="px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-[10px] text-amber-300">
                  offline_solo 仅放行离线安全 MCP
                </span>
              )}
            </div>
            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
              开启后，Handler 在本地暴露统一聚合入口，外部 Claude Code / Codex / Grok / CyberStrike / OpenCode 只需连接一个 `handler` 地址即可使用下方全部启用 MCP。
            </p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <CapsuleSelect
              size="xs"
              value={bus?.router_mode || "global_write"}
              onChange={(m) => {
                if (bus?.router_enabled) {
                  void handleToggleRouter(true, m);
                } else {
                  setBus((prev) => (prev ? { ...prev, router_mode: m } : prev));
                }
              }}
              options={[
                { value: "global_write", label: "写入外部 Agent 配置" },
                { value: "single_process", label: "仅单次进程注入" },
              ]}
            />
            <CapsuleSwitch
              checked={Boolean(bus?.router_enabled)}
              disabled={busyRouter}
              onChange={() => void handleToggleRouter(!bus?.router_enabled)}
              ariaLabel="MCP 路由总开关"
            />
          </div>
        </div>

        {/* Endpoint & Wired Agents Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[var(--border-subtle)]/60 text-[11px]">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => void handleCopyEndpoint()}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] font-mono text-[11px] text-sky-300 transition"
              title="点击复制 Streamable HTTP 端点"
            >
              <span>{bus?.router_http_endpoint || "http://127.0.0.1:6520/mcp"}</span>
              {copiedEndpoint ? (
                <Check className="w-3 h-3 text-emerald-400" />
              ) : (
                <Copy className="w-3 h-3 text-[var(--text-muted)]" />
              )}
            </button>
            <span className="px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[10px] text-[var(--text-muted)]">
              stdio: handler-cli mcp-proxy
            </span>
            {bus && bus.wired_agents.length > 0 && (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/25 text-[10px] text-emerald-300">
                <span>已接入外部 Agent:</span>
                <span className="font-mono">{bus.wired_agents.join(", ")}</span>
              </span>
            )}
          </div>

          <button
            type="button"
            onClick={() => setShowLogsDrawer((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
          >
            <Activity className="w-3.5 h-3.5 text-sky-400" />
            <span>
              MCP 调用日志（7天 · {bus?.recent_logs.length ?? 0} 条）
            </span>
            {showLogsDrawer ? (
              <ChevronUp className="w-3 h-3" />
            ) : (
              <ChevronDown className="w-3 h-3" />
            )}
          </button>
        </div>

        {/* H-08: Conflict-aware MCP config restore report (restored / conflicts / failed) */}
        {bus?.last_restore_report &&
          (bus.last_restore_report.restored.length > 0 ||
            bus.last_restore_report.conflicts.length > 0 ||
            bus.last_restore_report.failed.length > 0) && (
            <div className="p-3 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] space-y-2 text-[11px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[var(--text-primary)]">
                  最近一次外部配置恢复明细 (H-08 冲突感知恢复)
                </span>
                <div className="flex items-center gap-1.5 font-mono text-[10px]">
                  <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300">
                    已恢复 {bus.last_restore_report.restored.length}
                  </span>
                  <span className="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300">
                    冲突 {bus.last_restore_report.conflicts.length}
                  </span>
                  <span className="px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300">
                    失败 {bus.last_restore_report.failed.length}
                  </span>
                </div>
              </div>
              {[
                ...bus.last_restore_report.conflicts,
                ...bus.last_restore_report.failed,
                ...bus.last_restore_report.restored,
              ].map((r, i) => (
                <div
                  key={`${r.agent_id}-${i}`}
                  className="px-2.5 py-1.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-[var(--text-primary)]">
                      {r.agent_id} · {r.status}
                    </span>
                    <span className="font-mono text-[10px] text-[var(--text-muted)] truncate">
                      {r.target_path}
                    </span>
                  </div>
                  <div className="text-[10.5px] text-[var(--text-secondary)]">{r.detail}</div>
                  {r.backup_path && (
                    <div className="font-mono text-[10px] text-amber-300 truncate">
                      保留原备份供手动合并: {r.backup_path}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

        {/* Module 6 (§7.1): DOCKER_DAEMON_OFFLINE lightweight guard with one-click native fallback */}
        {dockerOfflineNotice && (
          <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/35 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="space-y-0.5 min-w-0 flex-1">
              <div className="font-semibold text-amber-200 font-mono">
                DOCKER_DAEMON_OFFLINE · {dockerOfflineNotice.item.name}
              </div>
              <div className="text-[11px] text-amber-100/80 break-words">
                {dockerOfflineNotice.message}
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                const target = dockerOfflineNotice.item;
                setDockerOfflineNotice(null);
                void handleSwitchDocker(target, false);
              }}
              className="px-3 py-1.5 rounded-full bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-100 text-[11px] font-medium shrink-0 transition"
            >
              保留当前原生版
            </button>
          </div>
        )}

        {/* Expandable 7-Day MCP Call Logs & Telemetry */}
        <AnimatePresence initial={false}>
          {showLogsDrawer && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              className="overflow-hidden"
            >
              <div className="pt-3 border-t border-[var(--border-subtle)]/60 space-y-3">
                {(bus?.call_stats_7d.length ?? 0) === 0 ? (
                  <div className="py-4 text-center text-xs text-[var(--text-muted)]">
                    近 7 天暂无经由 MCP 路由的外部工具调用记录。开启路由并由外部 Agent 调用工具后将实时统计耗时与失败率。
                  </div>
                ) : (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      {bus?.call_stats_7d.map((st) => (
                        <div
                          key={st.server_id}
                          className="p-3 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-xs space-y-1"
                        >
                          <div className="flex items-center justify-between font-mono">
                            <span className="font-semibold text-[var(--text-primary)]">
                              {st.server_id}
                            </span>
                            <span className="text-[11px] text-[var(--text-muted)]">
                              {st.total_calls} 次
                            </span>
                          </div>
                          <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
                            <span>平均 {Math.round(st.avg_duration_ms)} ms</span>
                            <span
                              className={
                                st.failure_rate > 0.1
                                  ? "text-rose-300"
                                  : "text-emerald-300"
                              }
                            >
                              失败率 {(st.failure_rate * 100).toFixed(1)}%
                            </span>
                          </div>
                          {st.last_error && (
                            <div className="text-[10px] font-mono text-rose-300 truncate">
                              最近错误: {st.last_error}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>

                    <div className="max-h-40 overflow-y-auto rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]/50 text-[11px] font-mono">
                      {bus?.recent_logs.slice(0, 20).map((log) => (
                        <div
                          key={log.id}
                          className="px-3 py-1.5 flex items-center justify-between gap-2"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                                log.success ? "bg-emerald-400" : "bg-rose-400"
                              }`}
                            />
                            <span className="text-[var(--text-primary)] truncate">
                              {log.server_id}:{log.tool_name}
                            </span>
                            <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                              via {log.caller_agent}
                            </span>
                          </div>
                          <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                            {log.duration_ms}ms
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </section>

      {/* ================= Section 2: 资源库中 (Installed MCP Library — Click to inspect Form/JSON) ================= */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-[var(--text-secondary)]" />
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              资源库中
            </h3>
            <span className="font-mono text-xs text-[var(--text-muted)]">
              {bus?.library.length ?? 0}
            </span>
            <span className="text-[11px] text-[var(--text-muted)] hidden sm:inline">
              · 点击任意 MCP 查看/编辑表单与 JSON 配置
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowCveKeys((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
            >
              <KeyRound className="w-3.5 h-3.5 text-emerald-400" />
              <span>CVE 密钥保险库</span>
            </button>
            <button
              type="button"
              onClick={onOpenAddCustomModal}
              className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-xs font-medium hover:opacity-90 transition"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>添加自定义 MCP</span>
            </button>
          </div>
        </div>

        {/* Collapsible CVE API Key Vault */}
        <AnimatePresence initial={false}>
          {showCveKeys && (
            <motion.form
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              onSubmit={(e) => void handleSaveCveKeys(e)}
              className="overflow-hidden"
            >
              <div className="p-3.5 rounded-2xl bg-[var(--bg-card)] border border-emerald-500/30 grid grid-cols-1 md:grid-cols-3 gap-2">
                <input
                  type="password"
                  value={nvdKeyDraft}
                  onChange={(e) => setNvdKeyDraft(e.target.value)}
                  placeholder={
                    cveSettings?.has_nvd_api_key
                      ? "NVD_API_KEY 已配置（留空保持不变）"
                      : "可选 NVD_API_KEY（提升速率上限）"
                  }
                  className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] outline-none"
                />
                <input
                  type="password"
                  value={ghTokenDraft}
                  onChange={(e) => setGhTokenDraft(e.target.value)}
                  placeholder={
                    cveSettings?.has_github_token
                      ? "GITHUB_TOKEN 已配置（留空保持不变）"
                      : "可选 GITHUB_TOKEN（PoC 检索防限流）"
                  }
                  className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] outline-none"
                />
                <div className="flex items-center justify-end">
                  <button
                    type="submit"
                    disabled={savingCve || (!nvdKeyDraft.trim() && !ghTokenDraft.trim())}
                    className="px-4 py-1.5 rounded-full bg-[var(--bg-popover)] hover:bg-[var(--accent-primary)] hover:text-[var(--accent-fg)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] disabled:opacity-45 transition"
                  >
                    {savingCve ? "加密保存中..." : "保存至系统保险库"}
                  </button>
                </div>
              </div>
            </motion.form>
          )}
        </AnimatePresence>

        {/* Installed MCP Rows */}
        <div className="space-y-2">
          {(bus?.library ?? []).map((item) => {
            const isExpanded = Boolean(expandedTools[item.id]);
            const isProbing = probingId === item.id;
            const isSwitchingDocker = switchingDockerId === item.id;
            const isStopped = item.last_probe_status === "host_app_stopped";
            const isError = item.last_probe_status === "error";
            const isDockerMode = item.runtime_mode === "docker";

            return (
              <div
                key={item.id}
                onClick={() => openDetailModal(item)}
                className={`p-4 rounded-2xl bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] cursor-pointer transition space-y-2.5 ${
                  item.enabled ? "" : "opacity-65"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  {/* Left: Authentic Brand Logo + Name + Tool Count / Status + Command Summary */}
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <McpBrandIcon id={item.id} name={item.name} size={36} className="mt-0.5" />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-semibold text-[var(--text-primary)]">
                          {item.name}
                        </span>
                        <span className="px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[10px] font-mono text-[var(--text-muted)]">
                          {item.transport}
                        </span>

                        {isStopped ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/12 border border-amber-500/30 text-[10px] text-amber-300">
                            <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                            <span>等待本体启动</span>
                          </span>
                        ) : isError ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/12 border border-rose-500/30 text-[10px] text-rose-300">
                            <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                            <span>连接异常</span>
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setExpandedTools((prev) => ({
                                ...prev,
                                [item.id]: !prev[item.id],
                              }));
                            }}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/25 text-[10px] text-emerald-300 hover:bg-emerald-500/20 transition"
                          >
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                            <span>{item.last_tool_count} 个工具</span>
                            {isExpanded ? (
                              <ChevronUp className="w-2.5 h-2.5" />
                            ) : (
                              <ChevronDown className="w-2.5 h-2.5" />
                            )}
                          </button>
                        )}
                      </div>

                      <div className="text-[11px] font-mono text-[var(--text-secondary)] truncate">
                        {item.summary_hint}
                      </div>

                      {/* Docker-MCP Live Environment Chips */}
                      {item.docker_env && (
                        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                              item.docker_env.wsl_available
                                ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                                : "bg-zinc-500/10 border-zinc-500/25 text-zinc-400"
                            }`}
                          >
                            WSL: {item.docker_env.wsl_available ? "就绪" : "未装"}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                              item.docker_env.kali_available
                                ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                                : "bg-zinc-500/10 border-zinc-500/25 text-zinc-400"
                            }`}
                          >
                            Kali: {item.docker_env.kali_available ? "就绪" : "未装"}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-mono border ${
                              item.docker_env.docker_available
                                ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                                : "bg-amber-500/10 border-amber-500/25 text-amber-300"
                            }`}
                          >
                            Docker: {item.docker_env.docker_available ? "在线" : "未启动"}
                          </span>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Right Controls: Optional Docker Mode Switcher + 探测 + 删除 + CapsuleSwitch */}
                  <div
                    className="flex items-center gap-2 shrink-0"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {item.docker_image && (
                      <div
                        className="inline-flex items-center p-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[10px]"
                        title={`一键在原生模式与 Docker 镜像 (${item.docker_image}) 之间切换`}
                      >
                        <button
                          type="button"
                          disabled={isSwitchingDocker}
                          onClick={() => {
                            if (isDockerMode) void handleSwitchDocker(item, false);
                          }}
                          className={`px-2 py-0.5 rounded-full transition ${
                            !isDockerMode
                              ? "bg-[var(--bg-popover)] text-[var(--text-primary)] font-medium"
                              : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          原生
                        </button>
                        <button
                          type="button"
                          disabled={isSwitchingDocker}
                          onClick={() => {
                            if (!isDockerMode) void handleSwitchDocker(item, true);
                          }}
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full transition ${
                            isDockerMode
                              ? "bg-sky-500/20 text-sky-300 font-medium"
                              : "text-[var(--text-muted)] hover:text-sky-300"
                          }`}
                        >
                          {isSwitchingDocker ? (
                            <Loader2 className="w-2.5 h-2.5 animate-spin" />
                          ) : (
                            <Box className="w-2.5 h-2.5" />
                          )}
                          <span>Docker</span>
                        </button>
                      </div>
                    )}

                    <button
                      type="button"
                      disabled={isProbing}
                      onClick={() => void handleProbeItem(item)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] hover:bg-[var(--bg-popover)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                    >
                      {isProbing ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <Activity className="w-3 h-3 text-emerald-400" />
                      )}
                      <span>探测</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setConfirmDeleteItem(item)}
                      title={`从资源库删除 ${item.name}`}
                      className="p-1.5 rounded-full bg-[var(--bg-canvas)] hover:bg-rose-500/15 border border-[var(--border-subtle)] hover:border-rose-500/35 text-[var(--text-muted)] hover:text-rose-300 transition"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>

                    <CapsuleSwitch
                      checked={item.enabled}
                      onChange={() => void handleToggleLibraryItem(item)}
                      ariaLabel={`启用或停用 ${item.name}`}
                    />
                  </div>
                </div>

                {/* Expandable Tool List */}
                <AnimatePresence initial={false}>
                  {isExpanded && item.tools.length > 0 && (
                    <motion.div
                      initial={{ opacity: 0, height: 0 }}
                      animate={{ opacity: 1, height: "auto" }}
                      exit={{ opacity: 0, height: 0 }}
                      className="overflow-hidden"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="pt-2 border-t border-[var(--border-subtle)]/50 flex flex-wrap gap-1.5">
                        {item.tools.map((t) => (
                          <span
                            key={t}
                            className="px-2.5 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[10px] text-emerald-300"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            );
          })}
        </div>
      </section>

      {/* ================= Section 3: 发现 (Discover — 12 Curated Security MCPs) ================= */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 px-1">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-sky-400" />
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              发现（网安 MCP 精选库）
            </h3>
            <span className="font-mono text-xs text-[var(--text-muted)]">
              {bus?.discover.length ?? 0}
            </span>
          </div>
          <span className="text-[11px] text-[var(--text-muted)]">
            支持 1 秒前置环境与本体体检；带 Docker 镜像的 MCP 支持一键切换下载并连接容器版
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {(bus?.discover ?? []).map((item) => {
            const busy = installingDiscoverId === item.id;
            const useDocker = Boolean(discoverDockerChoice[item.id]);
            return (
              <div
                key={item.id}
                className="p-4 rounded-2xl bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] flex flex-col justify-between gap-3 transition min-h-[184px]"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <McpBrandIcon id={item.id} name={item.name} size={32} />
                      <div className="min-w-0">
                        <div className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                          {item.name}
                        </div>
                        <div className="text-[10px] text-[var(--text-muted)] truncate">
                          {item.author} · {item.direction}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Connection Mode, Host Dependency & Optional Docker Switcher */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[10px] text-sky-300">
                      {item.connection_badge}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] border ${
                        item.dependency_badge === "独立运行"
                          ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                          : item.dependency_badge === "需 WSL"
                            ? "bg-sky-500/10 border-sky-500/25 text-sky-300"
                            : "bg-amber-500/10 border-amber-500/25 text-amber-300"
                      }`}
                    >
                      {item.dependency_badge}
                    </span>
                    {item.docker_image && !item.installed && (
                      <div className="inline-flex items-center p-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[10px]">
                        <button
                          type="button"
                          onClick={() =>
                            setDiscoverDockerChoice((prev) => ({ ...prev, [item.id]: false }))
                          }
                          className={`px-1.5 py-0.2 rounded-full transition ${
                            !useDocker
                              ? "bg-[var(--bg-popover)] text-[var(--text-primary)] font-medium"
                              : "text-[var(--text-muted)]"
                          }`}
                        >
                          原生
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setDiscoverDockerChoice((prev) => ({ ...prev, [item.id]: true }))
                          }
                          className={`inline-flex items-center gap-0.5 px-1.5 py-0.2 rounded-full transition ${
                            useDocker
                              ? "bg-sky-500/20 text-sky-300 font-medium"
                              : "text-[var(--text-muted)]"
                          }`}
                        >
                          <Box className="w-2.5 h-2.5" />
                          <span>Docker</span>
                        </button>
                      </div>
                    )}
                  </div>

                  <p className="text-[11px] text-[var(--text-secondary)] line-clamp-3 leading-relaxed">
                    {item.description}
                  </p>
                </div>

                <div className="flex items-center justify-between gap-2 pt-2 border-t border-[var(--border-subtle)]/50">
                  <span className="text-[10px] text-[var(--text-muted)] truncate">
                    {useDocker && item.docker_image ? item.docker_image : item.host_hint}
                  </span>
                  <button
                    type="button"
                    disabled={busy || item.installed}
                    onClick={() => void handleClickAddDiscover(item)}
                    className={`inline-flex items-center gap-1 px-3 py-1 rounded-full text-[11px] font-medium border transition shrink-0 ${
                      item.installed
                        ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300 cursor-default"
                        : "bg-[var(--bg-popover)] hover:bg-[var(--accent-primary)] hover:text-[var(--accent-fg)] border-[var(--border-strong)] text-[var(--text-primary)]"
                    }`}
                  >
                    {busy ? (
                      <>
                        <Loader2 className="w-3 h-3 animate-spin" />
                        <span>{useDocker ? "拉取中" : "体检中"}</span>
                      </>
                    ) : item.installed ? (
                      <>
                        <Check className="w-3 h-3" />
                        <span>已添加</span>
                      </>
                    ) : useDocker ? (
                      <>
                        <Download className="w-3 h-3" />
                        <span>拉取并连接</span>
                      </>
                    ) : (
                      <>
                        <Plus className="w-3 h-3" />
                        <span>添加</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* ================= Centered Modal 0: Magpie-Style MCP Detail / Edit Modal (Form + JSON) ================= */}
      <AnimatePresence>
        {detailItem && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setDetailItem(null)}
            className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px] flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 4 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-[660px] max-h-[86vh] rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl flex flex-col overflow-hidden text-xs"
            >
              {/* Modal Header: Brand Icon + Name (left) | 表单 / JSON segmented pill (right) */}
              <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <McpBrandIcon id={detailItem.id} name={formName || detailItem.name} size={24} />
                  <span className="text-sm font-semibold text-[var(--text-primary)] truncate">
                    {formName || detailItem.name}
                  </span>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <div className="inline-flex items-center p-0.5 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                    <button
                      type="button"
                      onClick={() => switchDetailTab("form")}
                      className={`px-3 py-1 rounded-md text-xs font-medium transition ${
                        detailTab === "form"
                          ? "bg-[var(--bg-card)] text-[var(--text-primary)] shadow-sm"
                          : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      表单
                    </button>
                    <button
                      type="button"
                      onClick={() => switchDetailTab("json")}
                      className={`px-3 py-1 rounded-md text-xs font-medium transition ${
                        detailTab === "json"
                          ? "bg-[var(--bg-card)] text-[var(--text-primary)] shadow-sm"
                          : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      JSON
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDetailItem(null)}
                    className="p-1.5 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>

              {/* Modal Body */}
              <div className="flex-1 overflow-y-auto p-5 space-y-4">
                {detailTab === "form" ? (
                  <>
                    {/* Optional Docker Variant Bar */}
                    {detailItem.docker_image && (
                      <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-sky-500/25 flex flex-wrap items-center justify-between gap-2">
                        <div className="space-y-0.5 min-w-0">
                          <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-primary)]">
                            <Box className="w-3.5 h-3.5 text-sky-400" />
                            <span>支持 Docker 容器模式</span>
                            <span className="font-mono text-[10px] text-sky-300 truncate">
                              {detailItem.docker_image}
                            </span>
                          </div>
                          <div className="text-[11px] text-[var(--text-muted)]">
                            当前模式：{detailItem.runtime_mode === "docker" ? "Docker 容器" : "原生 / 内置引擎"}
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={switchingDockerId === detailItem.id}
                          onClick={() =>
                            void handleSwitchDocker(
                              detailItem,
                              detailItem.runtime_mode !== "docker",
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-sky-500/15 hover:bg-sky-500/25 border border-sky-400/35 text-sky-300 text-[11px] font-medium transition shrink-0"
                        >
                          {switchingDockerId === detailItem.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <Download className="w-3 h-3" />
                          )}
                          <span>
                            {detailItem.runtime_mode === "docker"
                              ? "切回原生模式"
                              : "拉取并连接 Docker"}
                          </span>
                        </button>
                      </div>
                    )}

                    {/* 名称 */}
                    <div className="grid grid-cols-[72px_1fr] items-start gap-3">
                      <label className="pt-2 text-right text-[var(--text-secondary)]">名称</label>
                      <div className="space-y-1">
                        <input
                          value={formName}
                          onChange={(e) => setFormName(e.target.value)}
                          className="w-full px-3 py-1.5 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] focus:border-[var(--border-strong)] text-xs text-[var(--text-primary)] outline-none font-mono"
                        />
                        <p className="text-[11px] text-[var(--text-muted)]">
                          字母、数字、- 和 _ — Agent 用这个名字称呼它
                        </p>
                      </div>
                    </div>

                    {/* 备注 */}
                    <div className="grid grid-cols-[72px_1fr] items-start gap-3">
                      <label className="pt-2 text-right text-[var(--text-secondary)]">备注</label>
                      <div className="space-y-1">
                        <input
                          value={formNotes}
                          onChange={(e) => setFormNotes(e.target.value)}
                          placeholder="例如：本地安全分析引擎，只读"
                          className="w-full px-3 py-1.5 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] focus:border-[var(--border-strong)] text-xs text-[var(--text-primary)] outline-none"
                        />
                        <p className="text-[11px] text-[var(--text-muted)]">
                          可选：用任何语言写下它的用途、什么时候用。只保存在资源库里，不会交给任何 Agent
                        </p>
                      </div>
                    </div>

                    {/* 运行方式 */}
                    <div className="grid grid-cols-[72px_1fr] items-center gap-3">
                      <label className="text-right text-[var(--text-secondary)]">运行方式</label>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {(
                          [
                            { id: "stdio", label: "命令" },
                            { id: "streamable_http", label: "HTTP" },
                            { id: "sse", label: "SSE" },
                            ...(detailItem.source === "builtin" || detailItem.transport === "builtin_rust"
                              ? [{ id: "builtin_rust", label: "内置 Rust" }]
                              : []),
                          ] as { id: FormTransportKind; label: string }[]
                        ).map((opt) => (
                          <button
                            key={opt.id}
                            type="button"
                            onClick={() => setFormTransport(opt.id)}
                            className={`px-3 py-1 rounded-lg text-xs border transition ${
                              formTransport === opt.id
                                ? "bg-[var(--bg-card)] border-[var(--border-strong)] text-[var(--text-primary)] font-medium"
                                : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                            }`}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    {/* 命令 或 URL */}
                    <div className="grid grid-cols-[72px_1fr] items-start gap-3">
                      <label className="pt-2 text-right text-[var(--text-secondary)]">
                        {formTransport === "stdio" || formTransport === "builtin_rust" ? "命令" : "URL"}
                      </label>
                      <div className="space-y-1">
                        {formTransport === "stdio" || formTransport === "builtin_rust" ? (
                          <>
                            <textarea
                              rows={3}
                              value={formCommandLine}
                              onChange={(e) => setFormCommandLine(e.target.value)}
                              placeholder="C:\Windows\System32\wsl.exe -d kali-linux -- /usr/bin/python3 ..."
                              className="w-full px-3 py-2 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] focus:border-[var(--border-strong)] font-mono text-[11px] text-[var(--text-primary)] outline-none resize-y leading-relaxed"
                            />
                            <p className="text-[11px] text-[var(--text-muted)]">
                              命令及参数，就像在终端里输入的那样（带空格的路径请用双引号包裹）
                            </p>
                          </>
                        ) : (
                          <>
                            <input
                              value={formUrl}
                              onChange={(e) => setFormUrl(e.target.value)}
                              placeholder={
                                formTransport === "sse"
                                  ? "http://127.0.0.1:11432/sse"
                                  : "http://127.0.0.1:6520/mcp"
                              }
                              className="w-full px-3 py-1.5 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] focus:border-[var(--border-strong)] font-mono text-xs text-[var(--text-primary)] outline-none"
                            />
                            <p className="text-[11px] text-[var(--text-muted)]">
                              {formTransport === "sse"
                                ? "SSE 端点地址（受 ARTEX 同源 SSRF 护栏保护）"
                                : "Streamable HTTP MCP 服务端点 URL"}
                            </p>
                          </>
                        )}
                      </div>
                    </div>

                    {/* 环境变量 */}
                    <div className="grid grid-cols-[72px_1fr] items-start gap-3">
                      <label className="pt-1.5 text-right text-[var(--text-secondary)]">环境变量</label>
                      <div className="space-y-2">
                        {formEnvRows.map((row, idx) => (
                          <div key={idx} className="flex items-center gap-2">
                            <input
                              value={row.key}
                              onChange={(e) =>
                                setFormEnvRows((prev) =>
                                  prev.map((r, i) => (i === idx ? { ...r, key: e.target.value } : r)),
                                )
                              }
                              placeholder="KEY"
                              className="w-40 px-2.5 py-1 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                            />
                            <input
                              value={row.value}
                              onChange={(e) =>
                                setFormEnvRows((prev) =>
                                  prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)),
                                )
                              }
                              placeholder="VALUE 或 ${ENV_NAME}"
                              className="flex-1 px-2.5 py-1 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                            />
                            <button
                              type="button"
                              onClick={() =>
                                setFormEnvRows((prev) => prev.filter((_, i) => i !== idx))
                              }
                              className="p-1 rounded-md text-[var(--text-muted)] hover:text-rose-300"
                            >
                              <X className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                        <button
                          type="button"
                          onClick={() => setFormEnvRows((prev) => [...prev, { key: "", value: "" }])}
                          className="inline-flex items-center gap-1 text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          <span>添加</span>
                        </button>
                        <p className="text-[11px] text-[var(--text-muted)]">
                          值可以引用环境变量，写作 ${"{NAME}"}：令牌不会明文写入其他 Agent 的配置
                        </p>
                      </div>
                    </div>

                    {/* 启动超时 */}
                    <div className="grid grid-cols-[72px_1fr] items-start gap-3">
                      <label className="pt-2 text-right text-[var(--text-secondary)]">启动超时</label>
                      <div className="space-y-1">
                        <input
                          type="number"
                          min={5}
                          max={600}
                          value={formTimeout}
                          onChange={(e) => setFormTimeout(e.target.value)}
                          placeholder="留空默认 60 秒"
                          className="w-full px-3 py-1.5 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] focus:border-[var(--border-strong)] font-mono text-xs text-[var(--text-primary)] outline-none"
                        />
                        <p className="text-[11px] text-[var(--text-muted)]">
                          等待 MCP 服务器启动与握手的秒数（5–600）；留空使用默认值 60 秒
                        </p>
                      </div>
                    </div>
                  </>
                ) : (
                  /* JSON Editor View (Figure 7) */
                  <div className="grid grid-cols-[52px_1fr] items-start gap-3">
                    <label className="pt-2 text-right text-[var(--text-secondary)] font-mono">
                      JSON
                    </label>
                    <div className="space-y-2">
                      <textarea
                        rows={15}
                        value={jsonDraft}
                        onChange={(e) => {
                          setJsonDraft(e.target.value);
                          setJsonError(null);
                        }}
                        spellCheck={false}
                        className="w-full p-3.5 rounded-xl bg-[var(--bg-canvas)] border border-sky-500/45 focus:border-sky-400 font-mono text-[11px] text-[var(--text-primary)] outline-none resize-y leading-relaxed"
                      />
                      {jsonError && (
                        <div className="text-[11px] text-rose-300 font-mono">{jsonError}</div>
                      )}
                      <p className="text-[11px] text-[var(--text-muted)]">
                        与 Claude Code 的 .mcp.json 格式相同。像 ${"{NAME}"} 这样引用变量的值，在这里仍然是变量名。
                      </p>
                    </div>
                  </div>
                )}
              </div>

              {/* Modal Footer (Magpie Style) */}
              <div className="px-5 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/70 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteItem(detailItem)}
                    className="text-xs text-[var(--text-secondary)] hover:text-rose-300 transition"
                  >
                    从资源库移除
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const envObj = envRowsToRecord(formEnvRows);
                      const parsedTimeout = formTimeout.trim() ? Number(formTimeout.trim()) : 60;
                      const txt =
                        detailTab === "json"
                          ? jsonDraft
                          : formTransport === "stdio" || formTransport === "builtin_rust"
                            ? (() => {
                                const { command, args } = parseCommandLine(formCommandLine);
                                return buildMcpJsonString(
                                  formName,
                                  formTransport,
                                  command,
                                  args,
                                  envObj,
                                  parsedTimeout,
                                );
                              })()
                            : buildMcpJsonString(
                                formName,
                                formTransport,
                                formUrl.trim(),
                                [],
                                envObj,
                                parsedTimeout,
                              );
                      void navigator.clipboard?.writeText(txt);
                      onStatusToast("已复制 MCP JSON 配置到剪贴板");
                    }}
                    className="text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                  >
                    复制配置...
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setDetailItem(null)}
                    className="px-4 py-1.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    disabled={savingDetail}
                    onClick={() => void handleSaveDetail()}
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-[var(--accent-primary)] text-[var(--accent-fg)] text-xs font-semibold hover:opacity-90 disabled:opacity-50 transition"
                  >
                    {savingDetail && <Loader2 className="w-3 h-3 animate-spin" />}
                    <span>保存</span>
                  </button>
                </div>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* ================= Centered Modal 1: Disable MCP Router Confirm ================= */}
      <AnimatePresence>
        {confirmDisableRouter && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setConfirmDisableRouter(false)}
            className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px] flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.94 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.96 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-md rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] p-5 shadow-2xl space-y-4"
            >
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  关闭 MCP 路由并还原外部 Agent 配置？
                </h3>
                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                  关闭后，Handler 将停止对外暴露聚合端点 `/mcp`，并对外部 CLI 配置执行 SHA-256 冲突感知恢复（若检测到你手动修改过配置，将标记冲突并同时保留你的文件与原备份供手动合并）。
                </p>
              </div>
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmDisableRouter(false)}
                  className="px-4 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                >
                  取消
                </button>
                <button
                  type="button"
                  onClick={() => void handleToggleRouter(false)}
                  className="px-4 py-1.5 rounded-full bg-rose-500/85 hover:bg-rose-500 text-white text-xs font-medium"
                >
                  关闭并执行冲突感知恢复
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* ================= Centered Modal 2: Delete Library MCP Confirm ================= */}
      <AnimatePresence>
        {confirmDeleteItem && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setConfirmDeleteItem(null)}
            className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px] flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.94 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.96 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-md rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] p-5 shadow-2xl space-y-4"
            >
              <div className="space-y-1.5">
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  确认从资源库删除「{confirmDeleteItem.name}」？
                </h3>
                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                  删除后将从 MCP 路由和配置表中移除该服务（发现库中的 MCP 可随时重新添加）。
                </p>
              </div>
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmDeleteItem(null)}
                  className="px-4 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs text-[var(--text-secondary)]"
                >
                  取消
                </button>
                <button
                  type="button"
                  onClick={() => void handleConfirmDelete()}
                  className="px-4 py-1.5 rounded-full bg-rose-500/85 hover:bg-rose-500 text-white text-xs font-medium"
                >
                  确认删除
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* ================= Centered Modal 3: Pre-Flight Host-App Missing 3-Exit Fallback ================= */}
      <AnimatePresence>
        {preflightModal && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => setPreflightModal(null)}
            className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px] flex items-center justify-center p-4"
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.94, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 6 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-lg rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] p-5 shadow-2xl space-y-4"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                      前置体检：未检测到「{preflightModal.item.name}」依赖本体
                    </h3>
                    <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                      {preflightModal.check.message}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setPreflightModal(null)}
                  className="p-1 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {/* Exit 1: Manual host app path */}
              <div className="p-3.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
                <div className="text-xs font-medium text-[var(--text-primary)] flex items-center gap-1.5">
                  <FolderOpen className="w-3.5 h-3.5 text-sky-400" />
                  <span>① 手动指定已有本体路径 / 可执行文件</span>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    value={customHostPath}
                    onChange={(e) => setCustomHostPath(e.target.value)}
                    placeholder={`例如 ${preflightModal.item.host_hint}`}
                    className="flex-1 px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-xs font-mono text-[var(--text-primary)] outline-none"
                  />
                  <button
                    type="button"
                    disabled={!customHostPath.trim()}
                    onClick={() => void handlePreflightInstall(false)}
                    className="px-3.5 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-xs font-medium disabled:opacity-45 shrink-0"
                  >
                    校验并添加
                  </button>
                </div>
              </div>

              {/* Exit 2 & Exit 3 */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <a
                  href={preflightModal.check.download_url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] text-xs text-sky-300 transition"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>② 前往官方下载页</span>
                </a>

                <button
                  type="button"
                  onClick={() => void handlePreflightInstall(true)}
                  className="px-4 py-1.5 rounded-full bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-strong)] text-xs text-[var(--text-primary)] transition"
                >
                  ③ 先加入资源库（默认关闭）
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
};
