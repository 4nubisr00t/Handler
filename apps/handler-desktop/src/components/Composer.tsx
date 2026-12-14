import React, { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  AlertTriangle,
  ArrowUp,
  Atom,
  Bot,
  Brain,
  Check,
  ChevronDown,
  ChevronRight,
  FileUp,
  Folder,
  Gauge,
  Globe,
  Laptop,
  Layers,
  Lock,
  Minimize2,
  Network,
  Paperclip,
  Plus,
  Search,
  ShieldCheck,
  Sparkles,
  Square,
  X,
  Zap,
} from "lucide-react";
import { uploadWorkspaceFile } from "../api/bridge";
import {
  AgentBrandIcon,
  PRESET_SUBAGENTS,
  ProviderBrandIcon,
  SubagentGlyphIcon,
} from "./BrandIcons";
import { PortalPopover } from "./PortalPopover";
import type {
  ContextWindowSize,
  ExecutionMode,
  ExternalAgentStatusDto,
  GraphNode,
  GroupTelemetry,
  HostEnvironmentDto,
  InjectedUserMessageDto,
  JevGuardMode,
  ProviderSummaryDto,
  ReasoningEffort,
  RunContextUsage,
  SkillIndexEntry,
  WorkspaceFileDto,
  WorkspaceSummaryDto,
} from "../types/handler";

interface ComposerProps {
  prompt: string;
  onPromptChange: (val: string) => void;
  target: string;
  onTargetChange: (val: string) => void;
  goal: string;
  onGoalChange: (val: string) => void;
  workspaces: WorkspaceSummaryDto[];
  selectedWorkspace: string;
  onSelectWorkspace: (wsPath: string) => void;
  defaultWorkDir?: string;
  hostEnvironments: HostEnvironmentDto[];
  selectedHostEnv: string;
  onSelectHostEnv: (envId: string) => void;
  egressLocked: boolean;
  onToggleEgressLock: () => void;
  executionMode: ExecutionMode;
  onChangeExecutionMode: (m: ExecutionMode) => void;
  reasoningEffort: ReasoningEffort;
  onChangeReasoningEffort: (e: ReasoningEffort) => void;
  contextBudget: ContextWindowSize;
  onChangeContextBudget: (c: ContextWindowSize) => void;
  routingGroups: GroupTelemetry[];
  providers: ProviderSummaryDto[];
  selectedGroup: string;
  onChangeGroup: (g: string) => void;
  selectedModelLabel: string;
  onChangeModelLabel: (label: string) => void;
  subagent: string;
  onChangeSubagent: (s: string) => void;
  externalAgents: ExternalAgentStatusDto[];
  skills: SkillIndexEntry[];
  graphNodes?: GraphNode[];
  running: boolean;
  onSend: () => void;
  onInjectMessage?: () => void;
  pendingInjections?: InjectedUserMessageDto[];
  onCancel: () => void;
  onFileUploaded?: (file: WorkspaceFileDto) => void;
  onStatusToast?: (msg: string) => void;
  compact?: boolean;
  contextUsage?: RunContextUsage | null;
  compactingContext?: boolean;
  onCompactContext?: () => Promise<void>;
  jevGuardMode?: JevGuardMode;
  defaultJevGuardMode?: JevGuardMode;
  onChangeJevGuardMode?: (mode: JevGuardMode) => void;
  onSetDefaultJevGuardMode?: (mode: JevGuardMode) => void;
}

const JEV_GUARD_OPTIONS: {
  id: JevGuardMode;
  label: string;
  desc: string;
  tone: string;
  icon: React.ReactNode;
}[] = [
  {
    id: "request_review",
    label: "请求批准",
    desc: "高危操作阻塞并弹出人工审批卡片",
    tone: "text-zinc-200",
    icon: <Lock className="w-3.5 h-3.5" />,
  },
  {
    id: "jev_auto_judge",
    label: "JEV 裁决",
    desc: "JEV 结合 scope 自动判定，高危/越界自动降级审批",
    tone: "text-sky-300",
    icon: <ShieldCheck className="w-3.5 h-3.5" />,
  },
  {
    id: "turbo",
    label: "Turbo 全权限",
    desc: "跳过执行前人工阻塞，轨 A 防幻觉核查始终开启",
    tone: "text-amber-300",
    icon: <AlertTriangle className="w-3.5 h-3.5" />,
  },
];

const MODE_OPTIONS: {
  id: ExecutionMode;
  label: string;
  shortLabel: string;
  icon: React.ReactNode;
}[] = [
  { id: "fast", label: "快速", shortLabel: "快速", icon: <Zap className="w-3.5 h-3.5" /> },
  { id: "solo", label: "单体", shortLabel: "单体", icon: <Sparkles className="w-3.5 h-3.5" /> },
  {
    id: "master_worker",
    label: "主从",
    shortLabel: "主从",
    icon: <Network className="w-3.5 h-3.5" />,
  },
  { id: "swarm", label: "集群", shortLabel: "集群", icon: <Bot className="w-3.5 h-3.5" /> },
];

const EFFORT_OPTIONS: {
  id: ReasoningEffort;
  label: string;
  budget: string;
}[] = [
  { id: "low", label: "低", budget: "2K" },
  { id: "medium", label: "中", budget: "8K" },
  { id: "high", label: "高", budget: "16K" },
  { id: "xhigh", label: "极高", budget: "32K" },
  { id: "max", label: "极限", budget: "64K" },
];

const CONTEXT_OPTIONS: { id: ContextWindowSize; note: string }[] = [
  { id: "16K", note: "极速轻量" },
  { id: "32K", note: "常规单兵" },
  { id: "128K", note: "中等代码库" },
  { id: "256K", note: "长程审计" },
  { id: "512K", note: "整库 / 大包" },
  { id: "1M", note: "超长上下文" },
];

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      const idx = result.indexOf(",");
      resolve(idx >= 0 ? result.slice(idx + 1) : result);
    };
    reader.onerror = () => reject(reader.error || new Error("读取文件失败"));
    reader.readAsDataURL(file);
  });
}

export const Composer: React.FC<ComposerProps> = ({
  prompt,
  onPromptChange,
  target,
  onTargetChange,
  goal,
  onGoalChange,
  workspaces,
  selectedWorkspace,
  onSelectWorkspace,
  defaultWorkDir = "~/.handler/workspaces",
  hostEnvironments,
  selectedHostEnv,
  onSelectHostEnv,
  egressLocked,
  onToggleEgressLock,
  executionMode,
  onChangeExecutionMode,
  reasoningEffort,
  onChangeReasoningEffort,
  contextBudget,
  onChangeContextBudget,
  routingGroups,
  providers,
  selectedGroup,
  onChangeGroup,
  selectedModelLabel,
  onChangeModelLabel,
  subagent,
  onChangeSubagent,
  externalAgents,
  skills,
  graphNodes = [],
  running,
  onSend,
  onInjectMessage,
  pendingInjections = [],
  onCancel,
  onFileUploaded,
  onStatusToast,
  compact = false,
  contextUsage = null,
  compactingContext = false,
  onCompactContext,
  jevGuardMode = "request_review",
  defaultJevGuardMode = "request_review",
  onChangeJevGuardMode,
  onSetDefaultJevGuardMode,
}) => {
  const [uploadMenuOpen, setUploadMenuOpen] = useState(false);
  const [configMenuOpen, setConfigMenuOpen] = useState(false);
  const [contextPopoverOpen, setContextPopoverOpen] = useState(false);
  const [jevMenuOpen, setJevMenuOpen] = useState(false);
  const [popoverDir, setPopoverDir] = useState<"up" | "down">("down");
  const [activeCat, setActiveCat] = useState<
    "mode" | "model" | "subagent" | "effort" | "context" | null
  >(null);
  const [hostMenuOpen, setHostMenuOpen] = useState(false);
  const [wsMenuOpen, setWsMenuOpen] = useState(false);
  const [showTargetMeta, setShowTargetMeta] = useState(false);
  const [modelSearch, setModelSearch] = useState("");
  const [subagentSearch, setSubagentSearch] = useState("");
  const [attachedFiles, setAttachedFiles] = useState<WorkspaceFileDto[]>([]);
  const [modeSwitchNotice, setModeSwitchNotice] = useState<string | null>(null);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const configCapsuleRef = useRef<HTMLButtonElement>(null);
  const contextRingRef = useRef<HTMLButtonElement>(null);
  const jevBtnRef = useRef<HTMLButtonElement>(null);
  const hoverTimerRef = useRef<number | null>(null);

  const scheduleCategory = (
    cat: "mode" | "model" | "subagent" | "effort" | "context" | null,
  ) => {
    if (hoverTimerRef.current) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    if (activeCat === cat) return;
    // Instant swap if submenu is already open; gentle 35ms intent when opening fresh
    if (activeCat !== null) {
      setActiveCat(cat);
      return;
    }
    hoverTimerRef.current = window.setTimeout(() => {
      hoverTimerRef.current = null;
      setActiveCat(cat);
    }, 35);
  };

  useEffect(() => {
    if (!configMenuOpen) {
      setActiveCat(null);
    }
  }, [configMenuOpen]);

  useEffect(() => {
    return () => {
      if (hoverTimerRef.current) window.clearTimeout(hoverTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setUploadMenuOpen(false);
        setHostMenuOpen(false);
        setWsMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const showSubagentMenu =
    executionMode === "master_worker" || executionMode === "swarm";

  // `/` Skill autocomplete or `@` target/node autocomplete
  const autocomplete = useMemo(() => {
    const trimmed = prompt.trimStart();
    if (trimmed.startsWith("/")) {
      const q = trimmed.slice(1).split(/\s+/)[0].toLowerCase();
      return {
        kind: "skill" as const,
        items: skills
          .filter((s) => !q || s.meta.name.toLowerCase().includes(q))
          .slice(0, 6)
          .map((s) => ({
            id: s.meta.name,
            label: `/${s.meta.name}`,
            sub: s.meta.summary,
          })),
      };
    }
    const atMatch = prompt.match(/@([^\s@]*)$/);
    if (atMatch) {
      const q = atMatch[1].toLowerCase();
      return {
        kind: "node" as const,
        items: graphNodes
          .filter((n) => !q || n.title.toLowerCase().includes(q))
          .slice(0, 5)
          .map((n) => ({
            id: n.id,
            label: `@${n.title}`,
            sub: `${n.node_type} · ${n.id}`,
          })),
      };
    }
    return null;
  }, [prompt, skills, graphNodes]);

  const mentionedSkills = useMemo(() => {
    const out: { raw: string; slug: string; label: string }[] = [];
    const re = /@\[skill:([^\]|]+)\|([^\]]+)\]/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(prompt)) !== null) {
      out.push({ raw: m[0], slug: m[1], label: m[2] });
    }
    return out;
  }, [prompt]);

  const applyAutocomplete = (kind: "skill" | "node", label: string) => {
    if (kind === "skill") {
      const slug = label.replace(/^\//, "").trim();
      const rest = prompt.trimStart().replace(/^\/\S*\s*/, "");
      const chip = `@[skill:${slug}|${slug}]`;
      onPromptChange(`${chip} ${rest}`);
    } else {
      onPromptChange(prompt.replace(/@[^\s@]*$/, `${label} `));
    }
    textareaRef.current?.focus();
  };

  const handleFilesSelected = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setUploadMenuOpen(false);
    if (!selectedWorkspace) {
      onStatusToast?.("当前为自动新建会话目录模式，请先发送消息创建目录或选择一个项目后再上传附件");
      return;
    }
    for (const file of Array.from(files)) {
      try {
        const b64 = await readFileAsBase64(file);
        const uploaded = await uploadWorkspaceFile(
          selectedWorkspace,
          file.name,
          b64,
        );
        setAttachedFiles((prev) => [
          ...prev.filter((f) => f.relative_path !== uploaded.relative_path),
          uploaded,
        ]);
        onFileUploaded?.(uploaded);
        onStatusToast?.(`已上传至工作区: ${uploaded.relative_path}`);
      } catch (e) {
        onStatusToast?.(`文件上传失败: ${String(e)}`);
      }
    }
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  const handleSendWithAttachments = () => {
    if (!prompt.trim() && attachedFiles.length === 0) return;
    if (attachedFiles.length > 0 && !prompt.includes("[附件:")) {
      const refs = attachedFiles.map((f) => f.relative_path).join(", ");
      onPromptChange(`${prompt.trim()}\n[附件: ${refs}]`.trim());
      setTimeout(() => {
        setAttachedFiles([]);
        onSend();
      }, 0);
      return;
    }
    onSend();
  };

  const activeHost =
    hostEnvironments.find((h) => h.id === selectedHostEnv) ?? hostEnvironments[0];
  const activeWs = selectedWorkspace
    ? workspaces.find((w) => w.path === selectedWorkspace)
    : undefined;

  const modeOption =
    MODE_OPTIONS.find((m) => m.id === executionMode) ?? MODE_OPTIONS[1];
  const effortOption =
    EFFORT_OPTIONS.find((e) => e.id === reasoningEffort) ?? EFFORT_OPTIONS[2];

  const displayedModel = selectedModelLabel || `auto/${selectedGroup}`;

  // Grouped model sections: Handler routing groups, Magpie Gateway, and providers
  const groupedModels = useMemo(() => {
    const q = modelSearch.trim().toLowerCase();
    const sections: {
      id: string;
      title: string;
      iconId: string;
      badge: string;
      items: {
        key: string;
        group: string;
        label: string;
        sub: string;
        tag: string;
      }[];
    }[] = [];

    const routeItems = routingGroups
      .filter(
        (g) =>
          !q ||
          `auto/${g.name} ${g.strategy} ${g.members[0]?.model ?? ""}`
            .toLowerCase()
            .includes(q),
      )
      .map((g) => ({
        key: `group:${g.name}`,
        group: g.name,
        label: `auto/${g.name}`,
        sub: g.members[0]?.model
          ? `${g.strategy} · ${g.members[0].model}`
          : g.strategy,
        tag: "路由",
      }));
    if (routeItems.length > 0) {
      sections.push({
        id: "handler_routes",
        title: "Handler 路由组",
        iconId: "handler",
        badge: `${routeItems.length}`,
        items: routeItems,
      });
    }

    const magpieProvider = providers.find((p) =>
      p.id.toLowerCase().includes("magpie"),
    );
    const magpieModels =
      magpieProvider && magpieProvider.models.length > 0
        ? magpieProvider.models
        : [];
    const magpieItems = magpieModels
      .filter((m) => !q || `${magpieProvider?.id ?? "magpie"} magpie ${m}`.toLowerCase().includes(q))
      .map((m) => ({
        key: `magpie:${m}`,
        group: routingGroups[0]?.name || "offline_solo",
        label: `${magpieProvider?.id || "magpie"}/${m}`,
        sub: magpieProvider?.base_url || "local gateway",
        tag: "网关",
      }));
    if (magpieItems.length > 0 && magpieProvider) {
      sections.push({
        id: "magpie_gw",
        title: magpieProvider.display_name || "外部网关",
        iconId: "magpie",
        badge: `${magpieItems.length}`,
        items: magpieItems,
      });
    }

    for (const p of providers) {
      if (p.id.toLowerCase().includes("magpie")) continue;
      const filtered = p.models.filter(
        (m) => !q || `${p.id} ${p.display_name} ${m}`.toLowerCase().includes(q),
      );
      if (filtered.length === 0) continue;
      sections.push({
        id: `prov_${p.id}`,
        title: p.display_name || p.id,
        iconId: p.id,
        badge: p.is_local ? "本地显存" : "云端",
        items: filtered.map((m) => ({
          key: `prov:${p.id}:${m}`,
          group: routingGroups[0]?.name || "offline_solo",
          label: `${p.id}/${m}`,
          sub: p.base_url,
          tag: p.is_local ? "Local" : "Cloud",
        })),
      });
    }
    return sections;
  }, [routingGroups, providers, modelSearch]);

  const isLocalTargetModel = useMemo(() => {
    const low = displayedModel.toLowerCase();
    if (
      low.includes("strata") ||
      low.includes("offline_solo") ||
      low.includes("profile_5060") ||
      low.includes("profile_5080")
    ) {
      return true;
    }
    const provPrefix = displayedModel.split("/")[0];
    const prov = providers.find((p) => p.id === provPrefix);
    return Boolean(prov?.is_local);
  }, [displayedModel, providers]);

  const showLocalVramGuard =
    isLocalTargetModel && (contextBudget === "512K" || contextBudget === "1M");

  const budgetTokens = useMemo(() => {
    const map: Record<ContextWindowSize, number> = {
      "16K": 16384,
      "32K": 32768,
      "64K": 65536,
      "128K": 131072,
      "256K": 262144,
      "512K": 524288,
      "1M": 1048576,
    };
    return map[contextBudget] ?? 262144;
  }, [contextBudget]);

  const effectiveMaxCtx = contextUsage?.max_ctx ?? budgetTokens;
  const effectiveUsedTokens = contextUsage?.used_tokens ?? 0;
  const contextPercent = Math.min(
    100,
    Math.round((effectiveUsedTokens / Math.max(1, effectiveMaxCtx)) * 100),
  );
  const contextPercentLabel =
    effectiveUsedTokens > 0 && contextPercent === 0 ? "<1%" : `${contextPercent}%`;
  const effectiveRingPct =
    effectiveUsedTokens > 0 ? Math.max(4, contextPercent) : 0;
  const ringCircumference = 2 * Math.PI * 10;
  const ringOffset = ringCircumference * (1 - effectiveRingPct / 100);
  const ringColor =
    contextPercent >= 85
      ? "#f43f5e"
      : contextPercent >= 65
        ? "#f59e0b"
        : "#38bdf8";

  const formatTok = (n: number) =>
    n >= 1000 ? `${Math.round(n / 1000)}k` : `${n}`;

  return (
    <div ref={rootRef} className="relative w-full">
      <input
        ref={fileInputRef}
        type="file"
        multiple
        onChange={(e) => void handleFilesSelected(e.target.files)}
        className="hidden"
      />

      {/* Slash / Mention Autocomplete */}
      {autocomplete && autocomplete.items.length > 0 && (
        <div className="mb-2 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-1.5 space-y-0.5 z-30">
          {autocomplete.items.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => applyAutocomplete(autocomplete.kind, item.label)}
              className="w-full px-3 py-1.5 rounded-full text-left hover:bg-[var(--bg-card)] flex items-center justify-between gap-3 transition"
            >
              <span className="text-xs font-mono text-emerald-300 shrink-0">
                {item.label}
              </span>
              <span className="text-[11px] text-[var(--text-secondary)] truncate">
                {item.sub}
              </span>
            </button>
          ))}
        </div>
      )}

      {/* Main Composer Card */}
      <div className="rounded-3xl bg-[var(--bg-card)] border border-[var(--border-subtle)] focus-within:border-[var(--border-strong)] transition shadow-lg">
        {/* Top 3-Capsule Binding Bar (All-Capsule Custom Popovers) */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 pt-2.5 pb-2 border-b border-[var(--border-subtle)]">
          <div className="flex flex-wrap items-center gap-1.5">
            {/* Capsule 1: Host Environment */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setHostMenuOpen((v) => !v);
                  setWsMenuOpen(false);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-primary)] transition"
              >
                <Laptop className="w-3 h-3 text-sky-400" />
                <span>{activeHost?.label ?? "本地环境"}</span>
                <ChevronDown className="w-3 h-3 text-[var(--text-muted)]" />
              </button>

              {hostMenuOpen && (
                <div className="absolute left-0 top-9 z-40 w-60 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-1.5 space-y-0.5">
                  {hostEnvironments.map((env) => {
                    const active = env.id === activeHost?.id;
                    return (
                      <button
                        key={env.id}
                        type="button"
                        onClick={() => {
                          onSelectHostEnv(env.id);
                          setHostMenuOpen(false);
                        }}
                        className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                          active
                            ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                            : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70 hover:text-[var(--text-primary)]"
                        }`}
                      >
                        <span className="truncate">{env.label}</span>
                        {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Capsule 2: Project Workspace */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setWsMenuOpen((v) => !v);
                  setHostMenuOpen(false);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-primary)] transition"
              >
                <Folder className="w-3 h-3 text-amber-400" />
                <span className="max-w-[180px] truncate">
                  {activeWs
                    ? activeWs.display_name || activeWs.slug
                    : `默认 (${defaultWorkDir})`}
                </span>
                <ChevronDown className="w-3 h-3 text-[var(--text-muted)]" />
              </button>

              {wsMenuOpen && (
                <div className="absolute left-0 top-9 z-40 w-68 max-h-64 overflow-y-auto rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-1.5 space-y-0.5">
                  <button
                    type="button"
                    onClick={() => {
                      onSelectWorkspace("");
                      setWsMenuOpen(false);
                    }}
                    className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                      !selectedWorkspace
                        ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                        : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70 hover:text-[var(--text-primary)]"
                    }`}
                  >
                    <span className="truncate">默认工作目录（自动分会话）</span>
                    {!selectedWorkspace && <Check className="w-3.5 h-3.5 shrink-0" />}
                  </button>
                  <div className="my-1 border-t border-[var(--border-subtle)]" />
                  {workspaces.map((ws) => {
                    const active = ws.path === selectedWorkspace;
                    return (
                      <button
                        key={ws.path}
                        type="button"
                        onClick={() => {
                          onSelectWorkspace(ws.path);
                          setWsMenuOpen(false);
                        }}
                        className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                          active
                            ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                            : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70 hover:text-[var(--text-primary)]"
                        }`}
                      >
                        <span className="truncate">{ws.display_name || ws.slug}</span>
                        {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Capsule 3: Air-Gap Egress Lock */}
            <button
              type="button"
              onClick={onToggleEgressLock}
              className={`inline-flex items-center gap-1 px-3 py-1 rounded-full border text-[11px] font-medium transition ${
                egressLocked
                  ? "bg-emerald-500/12 border-emerald-500/35 text-emerald-300"
                  : "bg-sky-500/12 border-sky-500/35 text-sky-300"
              }`}
              title="切换物理断网/联网外发策略"
            >
              {egressLocked ? (
                <>
                  <Lock className="w-3 h-3" /> 断网锁
                </>
              ) : (
                <>
                  <Globe className="w-3 h-3" /> 允许外连
                </>
              )}
            </button>
          </div>

          <button
            type="button"
            onClick={() => setShowTargetMeta((v) => !v)}
            className="px-2.5 py-0.5 rounded-full hover:bg-[var(--bg-canvas)] text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition"
          >
            {showTargetMeta ? "收起靶标栏" : `靶标: ${target || "未设置"}`}
          </button>
        </div>

        {/* Optional Target & Goal row */}
        {showTargetMeta && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 px-3.5 pt-2.5">
            <input
              value={target}
              onChange={(e) => onTargetChange(e.target.value)}
              placeholder="Target (e.g. http://127.0.0.1:8080)"
              className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] outline-none"
            />
            <input
              value={goal}
              onChange={(e) => onGoalChange(e.target.value)}
              placeholder="Assessment / Research Goal"
              className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] outline-none"
            />
          </div>
        )}

        {/* Mentioned @[skill:SLUG|LABEL] Chips */}
        {mentionedSkills.length > 0 && (
          <div className="flex flex-wrap gap-1.5 px-3.5 pt-2">
            {mentionedSkills.map((sk) => (
              <span
                key={sk.raw}
                className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/35 text-[11px] font-mono text-emerald-300"
              >
                <Sparkles className="w-3 h-3" />
                <span>@{sk.label}</span>
                <button
                  type="button"
                  onClick={() => onPromptChange(prompt.replace(sk.raw, "").replace(/\s{2,}/g, " ").trimStart())}
                  className="hover:text-white"
                  title="移除技能引用"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))}
          </div>
        )}

        {modeSwitchNotice && (
          <div className="mx-3.5 mt-2 px-3 py-1 rounded-xl bg-amber-500/12 border border-amber-500/35 text-[11px] text-amber-200 flex items-center justify-between gap-2">
            <span>{modeSwitchNotice}</span>
            <button type="button" onClick={() => setModeSwitchNotice(null)} className="text-[10px] underline">
              知道了
            </button>
          </div>
        )}

        {/* Attached Upload File Capsules */}
        {attachedFiles.length > 0 && (
          <div className="flex flex-wrap gap-1.5 px-3.5 pt-2.5">
            {attachedFiles.map((f) => (
              <span
                key={f.relative_path}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[11px] font-mono text-[var(--text-primary)]"
              >
                <Paperclip className="w-3 h-3 text-sky-400" />
                <span>{f.name}</span>
                <button
                  type="button"
                  onClick={() =>
                    setAttachedFiles((prev) =>
                      prev.filter((x) => x.relative_path !== f.relative_path),
                    )
                  }
                  className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))}
          </div>
        )}

        {/* Textarea */}
        <div className="px-4 pt-2.5 pb-1">
          {showLocalVramGuard && (
            <div className="mb-2 flex items-center gap-2 px-3 py-1.5 rounded-xl bg-amber-500/12 border border-amber-500/35 text-[11px] text-amber-200">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>
                已选择 {contextBudget} 上下文且当前为本地 Strata 模型，执行时将自动按模型 max_ctx 软钳位以防显存溢出（云端长上下文模型全额放行）。
              </span>
            </div>
          )}
          {running && pendingInjections.length > 0 && (
            <div className="mb-2 flex items-center gap-2 px-2.5 py-1.5 rounded-xl bg-sky-500/10 border border-sky-500/30 text-[11px] text-sky-200">
              <span className="px-1.5 py-0.5 rounded-full bg-sky-500/20 text-sky-300 font-mono text-[10px] shrink-0">
                已排队插入 ({pendingInjections.length})
              </span>
              <span className="truncate flex-1 text-sky-100/90">
                {pendingInjections[pendingInjections.length - 1]?.content}
              </span>
              <span className="text-[10px] text-sky-300/75 shrink-0">
                将在下一步自动吸收
              </span>
            </div>
          )}
          <textarea
            ref={textareaRef}
            rows={compact ? 2 : 3}
            value={prompt}
            onChange={(e) => onPromptChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                if (running) {
                  if (prompt.trim() && onInjectMessage) {
                    onInjectMessage();
                  }
                } else if (prompt.trim() || attachedFiles.length > 0) {
                  handleSendWithAttachments();
                }
              }
            }}
            placeholder={
              running
                ? "任务进行中，随时输入补充信息或纠偏指令，按 Enter 即可实时插入当前对话..."
                : "输入研究目标、/ 选择 Skill、@ 引用图谱节点或 bash: 执行命令..."
            }
            className="w-full resize-none bg-transparent text-sm text-[var(--text-primary)] placeholder:text-[var(--text-muted)] outline-none leading-relaxed"
          />
        </div>

        {/* Bottom Controls: `+` (Upload File Only) + Unified Model Capsule (Screenshot 2/3/4) + Send */}
        <div className="relative flex flex-wrap items-center justify-between gap-2 px-3.5 pb-3 pt-1">
          <div className="flex items-center gap-2 relative min-w-0 flex-1">
            {/* + Button -> Screenshot 3 Upload File Menu */}
            <div className="relative shrink-0">
              <button
                type="button"
                onClick={() => {
                  setUploadMenuOpen((v) => !v);
                  setConfigMenuOpen(false);
                }}
                className={`w-8 h-8 rounded-full flex items-center justify-center border transition ${
                  uploadMenuOpen
                    ? "bg-[var(--bg-popover)] text-[var(--text-primary)] border-[var(--border-strong)]"
                    : "bg-[var(--bg-canvas)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]"
                }`}
                title="上传文件"
              >
                <Plus className="w-4 h-4" />
              </button>

              {uploadMenuOpen && (
                <div className="absolute left-0 bottom-10 z-50 w-44 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-1.5">
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-full text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
                  >
                    <FileUp className="w-4 h-4 text-[var(--text-secondary)]" />
                    <span>上传文件</span>
                  </button>
                </div>
              )}
            </div>

            {/* Unified Summary Capsule -> Portal Side-by-Side Flyout */}
            <div className="relative min-w-0 flex-1 max-w-full">
              <button
                ref={configCapsuleRef}
                type="button"
                onClick={() => {
                  setConfigMenuOpen((v) => !v);
                  setUploadMenuOpen(false);
                }}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full border text-xs transition max-w-full overflow-hidden whitespace-nowrap ${
                  configMenuOpen
                    ? "bg-[var(--bg-popover)] border-[var(--border-strong)] text-[var(--text-primary)]"
                    : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]"
                }`}
              >
                <Atom className="w-3.5 h-3.5 text-[var(--text-primary)] shrink-0" />
                <span className="font-mono text-[var(--text-primary)] min-w-0 flex-1 max-w-[180px] truncate">
                  {displayedModel}
                </span>
                <span className="text-[var(--text-muted)] shrink-0">·</span>
                <span className="shrink-0 whitespace-nowrap">{modeOption.shortLabel}</span>
                <span className="text-[var(--text-muted)] shrink-0">·</span>
                <span className="shrink-0 whitespace-nowrap">{effortOption.label}</span>
                <span className="text-[var(--text-muted)] shrink-0">·</span>
                <span className="font-mono shrink-0 whitespace-nowrap">{contextBudget}</span>
              </button>

              <PortalPopover
                open={configMenuOpen}
                anchorRef={configCapsuleRef}
                onClose={() => setConfigMenuOpen(false)}
                placement="auto"
                offset={10}
                onResolvedDirection={setPopoverDir}
              >
                <div className="relative">
                  {/* Left Parameter Menu Card (fixed footprint so PortalPopover never jumps) */}
                  <div className="w-60 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-1.5 space-y-0.5">
                    <button
                      type="button"
                      onMouseEnter={() => scheduleCategory("mode")}
                      onClick={() => setActiveCat("mode")}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                        activeCat === "mode"
                          ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <span>模式</span>
                      <span className="flex items-center gap-1 text-[var(--text-muted)]">
                        <span>{modeOption.label}</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </span>
                    </button>

                    <button
                      type="button"
                      onMouseEnter={() => scheduleCategory("model")}
                      onClick={() => setActiveCat("model")}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                        activeCat === "model"
                          ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <span>模型</span>
                      <span className="flex items-center gap-1 text-[var(--text-muted)] max-w-[140px]">
                        <span className="truncate font-mono">{displayedModel}</span>
                        <ChevronRight className="w-3.5 h-3.5 shrink-0" />
                      </span>
                    </button>

                    {showSubagentMenu && (
                      <button
                        type="button"
                        onMouseEnter={() => scheduleCategory("subagent")}
                        onClick={() => setActiveCat("subagent")}
                        className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                          activeCat === "subagent"
                            ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                            : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                        }`}
                      >
                        <span>子智能体</span>
                        <span className="flex items-center gap-1 text-[var(--text-muted)] max-w-[125px]">
                          <span className="truncate">
                            {subagent === "follow" ? "跟随主路由" : subagent}
                          </span>
                          <ChevronRight className="w-3.5 h-3.5 shrink-0" />
                        </span>
                      </button>
                    )}

                    <button
                      type="button"
                      onMouseEnter={() => scheduleCategory("effort")}
                      onClick={() => setActiveCat("effort")}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                        activeCat === "effort"
                          ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <span>推理强度</span>
                      <span className="flex items-center gap-1 text-[var(--text-muted)]">
                        <span>{effortOption.label}</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </span>
                    </button>

                    <button
                      type="button"
                      onMouseEnter={() => scheduleCategory("context")}
                      onClick={() => setActiveCat("context")}
                      className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                        activeCat === "context"
                          ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                          : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                      }`}
                    >
                      <span>上下文</span>
                      <span className="flex items-center gap-1 text-[var(--text-muted)] font-mono">
                        <span>{contextBudget}</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </span>
                    </button>
                  </div>

                  {/* Right Sub-Options Floating Capsule Card: Zero-Reflow Side-Sliding Submenu */}
                  <AnimatePresence>
                    {activeCat && (
                      <motion.div
                        key="composer-submenu-card"
                        initial={{ opacity: 0, x: -10 }}
                        animate={{ opacity: 1, x: 0 }}
                        exit={{ opacity: 0, x: -8 }}
                        transition={{
                          duration: 0.14,
                          ease: [0.22, 1, 0.36, 1],
                        }}
                        style={{
                          willChange: "transform, opacity",
                        }}
                        className={`absolute left-[calc(100%+8px)] ${
                          popoverDir === "up" ? "bottom-0" : "top-0"
                        } w-80 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-2 space-y-1.5 max-h-[min(360px,52vh)] overflow-y-auto`}
                      >
                        {activeCat === "mode" &&
                          MODE_OPTIONS.map((m) => {
                            const active = executionMode === m.id;
                            return (
                              <button
                                key={m.id}
                                type="button"
                                onClick={() => {
                                  if (executionMode !== m.id) {
                                    onChangeExecutionMode(m.id);
                                    if (running || compact) {
                                      setModeSwitchNotice(`已切换为「${m.label}」模式，将在下一轮对话生效（正在进行的工具步骤不受影响）。`);
                                    }
                                  }
                                  setConfigMenuOpen(false);
                                }}
                                className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                                  active
                                    ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                                    : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70 hover:text-[var(--text-primary)]"
                                }`}
                              >
                                <span className="flex items-center gap-2">
                                  {m.icon}
                                  <span>{m.label}</span>
                                </span>
                                {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                              </button>
                            );
                          })}

                    {activeCat === "model" && (
                      <div className="space-y-2">
                        <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] sticky top-0 z-10">
                          <Search className="w-3 h-3 text-[var(--text-muted)] shrink-0" />
                          <input
                            value={modelSearch}
                            onChange={(e) => setModelSearch(e.target.value)}
                            placeholder="搜索供应商、路由组或模型..."
                            className="w-full bg-transparent text-[11px] text-[var(--text-primary)] outline-none"
                          />
                        </div>

                        {groupedModels.map((sec) => (
                          <div key={sec.id} className="space-y-0.5">
                            <div className="flex items-center justify-between px-2 pt-1 pb-0.5 text-[10px] font-semibold text-[var(--text-muted)] uppercase tracking-wider">
                              <span className="flex items-center gap-1.5">
                                <ProviderBrandIcon id={sec.iconId} size={14} />
                                <span>{sec.title}</span>
                              </span>
                              <span className="font-mono">{sec.badge}</span>
                            </div>
                            {sec.items.map((choice) => {
                              const active = displayedModel === choice.label;
                              return (
                                <button
                                  key={choice.key}
                                  type="button"
                                  onClick={() => {
                                    onChangeGroup(choice.group);
                                    onChangeModelLabel(choice.label);
                                    setConfigMenuOpen(false);
                                  }}
                                  className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                                    active
                                      ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                      : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70 hover:text-[var(--text-primary)]"
                                  }`}
                                >
                                  <span className="flex items-center gap-2 min-w-0">
                                    <span className="truncate font-mono text-[11px]">
                                      {choice.label}
                                    </span>
                                  </span>
                                  <span className="flex items-center gap-1.5 shrink-0">
                                    <span className="text-[10px] text-[var(--text-muted)]">
                                      {choice.tag}
                                    </span>
                                    {active && <Check className="w-3.5 h-3.5" />}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        ))}
                      </div>
                    )}

                    {activeCat === "subagent" && (
                      <div className="space-y-2">
                        <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] sticky top-0 z-10">
                          <Search className="w-3 h-3 text-[var(--text-muted)] shrink-0" />
                          <input
                            value={subagentSearch}
                            onChange={(e) => setSubagentSearch(e.target.value)}
                            placeholder="搜索外部 Agent 或路由模型..."
                            className="w-full bg-transparent text-[11px] text-[var(--text-primary)] outline-none"
                          />
                        </div>

                        <button
                          type="button"
                          onClick={() => {
                            onChangeSubagent("follow");
                            setConfigMenuOpen(false);
                          }}
                          className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                            subagent === "follow"
                              ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium"
                              : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                          }`}
                        >
                          <span>跟随主路由</span>
                          {subagent === "follow" && (
                            <Check className="w-3.5 h-3.5" />
                          )}
                        </button>

                        <div className="px-2 pt-1 text-[10px] font-semibold text-[var(--text-muted)]">
                          预设专业子智能体（内置专家路由）
                        </div>
                        {PRESET_SUBAGENTS.filter(
                          (p) =>
                            !subagentSearch.trim() ||
                            `${p.label} ${p.id} ${p.description}`
                              .toLowerCase()
                              .includes(subagentSearch.trim().toLowerCase()),
                        ).map((p) => {
                          const active = subagent === p.id;
                          return (
                            <button
                              key={p.id}
                              type="button"
                              onClick={() => {
                                onChangeSubagent(p.id);
                                setConfigMenuOpen(false);
                              }}
                              title={p.description}
                              className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                                active
                                  ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                  : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                              }`}
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <SubagentGlyphIcon kind={p.id} size={18} />
                                <span className="truncate">{p.label}</span>
                              </span>
                              {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                            </button>
                          );
                        })}

                        {executionMode === "swarm" ? (
                          <>
                            <div className="px-2 pt-1 text-[10px] font-semibold text-[var(--text-muted)]">
                              已接入外部 CLI Agent（仅集群 Cluster 模式可用）
                            </div>
                            {externalAgents
                              .filter(
                                (a) =>
                                  a.enabled &&
                                  (!subagentSearch.trim() ||
                                    `${a.label} ${a.id}`
                                      .toLowerCase()
                                      .includes(subagentSearch.trim().toLowerCase())),
                              )
                              .map((a) => {
                                const active = subagent === a.id;
                                return (
                                  <button
                                    key={a.id}
                                    type="button"
                                    onClick={() => {
                                      onChangeSubagent(a.id);
                                      setConfigMenuOpen(false);
                                    }}
                                    className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                                      active
                                        ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                        : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                                    }`}
                                  >
                                    <span className="flex items-center gap-2 min-w-0">
                                      <AgentBrandIcon id={a.id} size={18} />
                                      <span className="truncate">{a.label}</span>
                                      {a.installed && (
                                        <span className="px-1.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 text-[9px] font-mono shrink-0">
                                          CLI
                                        </span>
                                      )}
                                    </span>
                                    {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                                  </button>
                                );
                              })}
                          </>
                        ) : (
                          <div className="px-2.5 py-1.5 rounded-xl bg-[var(--bg-card)]/50 border border-[var(--border-subtle)] text-[10px] text-[var(--text-muted)]">
                            外部 CLI Agent 仅在「集群 (Cluster)」模式开放；子智能体默认跟随主模型，仅当主模型选择 Handler 路由组时启用士兵槽位。
                          </div>
                        )}

                        {groupedModels.map((sec) => (
                          <div key={`sub_${sec.id}`} className="space-y-0.5">
                            <div className="flex items-center justify-between px-2 pt-1 pb-0.5 text-[10px] font-semibold text-[var(--text-muted)]">
                              <span className="flex items-center gap-1.5">
                                <ProviderBrandIcon id={sec.iconId} size={14} />
                                <span>{sec.title}</span>
                              </span>
                            </div>
                            {sec.items
                              .filter(
                                (item) =>
                                  !subagentSearch.trim() ||
                                  item.label
                                    .toLowerCase()
                                    .includes(subagentSearch.trim().toLowerCase()),
                              )
                              .map((choice) => {
                                const active = subagent === choice.label;
                                return (
                                  <button
                                    key={`sub_${choice.key}`}
                                    type="button"
                                    onClick={() => {
                                      onChangeSubagent(choice.label);
                                      setConfigMenuOpen(false);
                                    }}
                                    className={`w-full flex items-center justify-between px-3 py-1.5 rounded-full text-xs transition ${
                                      active
                                        ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                        : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                                    }`}
                                  >
                                    <span className="truncate font-mono text-[11px]">
                                      {choice.label}
                                    </span>
                                    {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                                  </button>
                                );
                              })}
                          </div>
                        ))}
                      </div>
                    )}

                    {activeCat === "effort" &&
                      EFFORT_OPTIONS.map((ef) => {
                        const active = reasoningEffort === ef.id;
                        return (
                          <button
                            key={ef.id}
                            type="button"
                            onClick={() => {
                              onChangeReasoningEffort(ef.id);
                              setConfigMenuOpen(false);
                            }}
                            className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs transition ${
                              active
                                ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                            }`}
                          >
                            <span className="flex items-center gap-2">
                              <Brain className="w-3.5 h-3.5" />
                              <span>
                                {ef.label} ({ef.budget})
                              </span>
                            </span>
                            {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                          </button>
                        );
                      })}

                    {activeCat === "context" &&
                      CONTEXT_OPTIONS.map((ctx) => {
                        const active = contextBudget === ctx.id;
                        const isLong = ctx.id === "512K" || ctx.id === "1M";
                        return (
                          <button
                            key={ctx.id}
                            type="button"
                            onClick={() => {
                              onChangeContextBudget(ctx.id);
                              setConfigMenuOpen(false);
                            }}
                            className={`w-full flex items-center justify-between px-3 py-2 rounded-full text-xs font-mono transition ${
                              active
                                ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                            }`}
                          >
                            <span className="flex items-center gap-2">
                              {isLong || ctx.id === "256K" ? (
                                <Layers className="w-3.5 h-3.5 text-sky-400" />
                              ) : (
                                <Gauge className="w-3.5 h-3.5" />
                              )}
                              <span>{ctx.id}</span>
                              <span className="font-sans text-[10px] text-[var(--text-muted)]">
                                {ctx.note}
                              </span>
                            </span>
                            {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                          </button>
                        );
                      })}
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              </PortalPopover>
            </div>
          </div>

          {/* Right Side: Context Progress Ring + Send / Cancel Button */}
          <div className="flex items-center gap-2 shrink-0">
            <div className="relative">
              <button
                ref={contextRingRef}
                type="button"
                onClick={() => setContextPopoverOpen((v) => !v)}
                className={`w-8 h-8 rounded-full bg-[var(--bg-canvas)] border flex items-center justify-center transition ${
                  contextPopoverOpen
                    ? "border-[var(--border-strong)] ring-2 ring-[var(--border-subtle)]"
                    : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                }`}
                title={`点击展开/收起上下文窗口详情 · ${contextPercentLabel} (${formatTok(effectiveUsedTokens)} / ${formatTok(effectiveMaxCtx)})`}
              >
                <svg className="w-6 h-6 -rotate-90" viewBox="0 0 24 24">
                  <circle
                    cx="12"
                    cy="12"
                    r="10"
                    fill="none"
                    stroke="rgba(161,161,161,0.22)"
                    strokeWidth="2.5"
                  />
                  <circle
                    cx="12"
                    cy="12"
                    r="10"
                    fill="none"
                    stroke={ringColor}
                    strokeWidth="2.5"
                    strokeLinecap="round"
                    strokeDasharray={ringCircumference}
                    strokeDashoffset={ringOffset}
                  />
                </svg>
              </button>

              <PortalPopover
                open={contextPopoverOpen}
                anchorRef={contextRingRef}
                onClose={() => setContextPopoverOpen(false)}
                placement="top-start"
                offset={8}
                className="w-72 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-3 space-y-2.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[var(--text-primary)]">
                    活跃窗口 {contextPercentLabel}
                  </span>
                  <span className="font-mono text-[11px] text-[var(--text-secondary)]">
                    {formatTok(effectiveUsedTokens)} / {formatTok(effectiveMaxCtx)}
                  </span>
                </div>
                <div className="h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all"
                    style={{
                      width: `${effectiveUsedTokens > 0 ? Math.max(3, contextPercent) : 0}%`,
                      backgroundColor: ringColor,
                    }}
                  />
                </div>
                {contextUsage && (
                  <>
                    <div className="grid grid-cols-3 gap-1.5 text-[10px] font-mono text-[var(--text-muted)]">
                      <div className="px-2 py-1 rounded-lg bg-[var(--bg-canvas)] min-w-0">
                        <div className="truncate">主模型</div>
                        <div className="text-[var(--text-primary)] truncate">
                          {formatTok(contextUsage.main_model_tokens)}
                        </div>
                      </div>
                      <div className="px-2 py-1 rounded-lg bg-[var(--bg-canvas)] min-w-0">
                        <div className="truncate">JEV</div>
                        <div className="text-[var(--text-primary)] truncate">
                          {formatTok(contextUsage.jev_tokens)}
                        </div>
                      </div>
                      <div className="px-2 py-1 rounded-lg bg-[var(--bg-canvas)] min-w-0">
                        <div className="truncate">MCP 摘要</div>
                        <div className="text-[var(--text-primary)] truncate">
                          {formatTok(contextUsage.mcp_tokens)}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center justify-between text-[10px] font-mono text-[var(--text-muted)] px-0.5">
                      <span>
                        累计消耗: {formatTok(contextUsage.cumulative_tokens ?? contextUsage.used_tokens)}
                      </span>
                      <span>
                        已折叠: {contextUsage.folded_message_count ?? 0} 条
                      </span>
                    </div>
                  </>
                )}
                <button
                  type="button"
                  disabled={!onCompactContext || compactingContext}
                  onClick={() => {
                    if (onCompactContext) {
                      void onCompactContext();
                    }
                  }}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-full bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-primary)] disabled:opacity-45 transition"
                >
                  <Minimize2 className="w-3 h-3" />
                  <span>{compactingContext ? "压缩中..." : "⤢ 压缩上下文"}</span>
                </button>
              </PortalPopover>
            </div>

            {/* v0.6.1 JEV Track-B Permission Mode Icon Button (🔒 Request Review / 🛡️ JEV Auto-Judge / ⚠️ Turbo) */}
            <div className="relative">
              {(() => {
                const curJev =
                  JEV_GUARD_OPTIONS.find((o) => o.id === jevGuardMode) ??
                  JEV_GUARD_OPTIONS[0];
                const isSessionOverride = jevGuardMode !== defaultJevGuardMode;
                return (
                  <>
                    <button
                      ref={jevBtnRef}
                      type="button"
                      onClick={() => setJevMenuOpen((v) => !v)}
                      className={`w-8 h-8 rounded-full bg-[var(--bg-canvas)] border flex items-center justify-center transition ${
                        jevMenuOpen
                          ? "border-[var(--border-strong)] ring-2 ring-[var(--border-subtle)]"
                          : jevGuardMode === "turbo"
                            ? "border-amber-500/45 hover:border-amber-400/70"
                            : jevGuardMode === "jev_auto_judge"
                              ? "border-sky-500/45 hover:border-sky-400/70"
                              : "border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                      } ${curJev.tone}`}
                      title={`执行权限模式：${curJev.label}（${isSessionOverride ? "当前会话覆盖" : "来自全局默认"}）· 轨 A 防幻觉核查强制开启`}
                    >
                      {curJev.icon}
                    </button>

                    <PortalPopover
                      open={jevMenuOpen}
                      anchorRef={jevBtnRef}
                      onClose={() => setJevMenuOpen(false)}
                      placement="top-end"
                      offset={8}
                      className="w-76 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-2 space-y-1 text-xs animate-none!"
                    >
                      <div className="flex items-center justify-between px-2.5 pt-1 pb-1.5 border-b border-[var(--border-subtle)]">
                        <span className="font-semibold text-[var(--text-primary)]">
                          执行权限模式
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${
                            isSessionOverride
                              ? "bg-sky-500/15 text-sky-300"
                              : "bg-[var(--bg-card)] text-[var(--text-muted)]"
                          }`}
                        >
                          {isSessionOverride ? "当前会话覆盖" : "来自全局默认"}
                        </span>
                      </div>
                      <div className="space-y-1 py-0.5">
                        {JEV_GUARD_OPTIONS.map((opt) => {
                          const active = jevGuardMode === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              onClick={() => {
                                onChangeJevGuardMode?.(opt.id);
                                setJevMenuOpen(false);
                              }}
                              className={`w-full flex items-start justify-between gap-2.5 px-2.5 py-2 rounded-xl text-left transition ${
                                active
                                  ? "bg-[var(--bg-card)] text-[var(--text-primary)]"
                                  : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/70"
                              }`}
                            >
                              <span className={`mt-0.5 shrink-0 ${opt.tone}`}>
                                {opt.icon}
                              </span>
                              <span className="flex-1 min-w-0">
                                <span className="block font-medium text-[var(--text-primary)]">
                                  {opt.label}
                                </span>
                                <span className="block text-[10.5px] text-[var(--text-muted)] leading-snug mt-0.5">
                                  {opt.desc}
                                </span>
                              </span>
                              {active && (
                                <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                              )}
                            </button>
                          );
                        })}
                      </div>
                      <div className="pt-1.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-2 px-2">
                        <span className="text-[10px] text-emerald-300/90 font-mono">
                          🛡️ 轨 A 防幻觉核查常驻开启
                        </span>
                        {isSessionOverride && onSetDefaultJevGuardMode && (
                          <button
                            type="button"
                            onClick={() => {
                              onSetDefaultJevGuardMode(jevGuardMode);
                              setJevMenuOpen(false);
                            }}
                            className="text-[10px] text-sky-300 hover:underline shrink-0"
                          >
                            设为全局默认
                          </button>
                        )}
                      </div>
                    </PortalPopover>
                  </>
                );
              })()}
            </div>

            {running ? (
              <div className="flex items-center gap-1.5">
                {onInjectMessage && (
                  <button
                    type="button"
                    disabled={!prompt.trim()}
                    onClick={onInjectMessage}
                    className="h-8 px-3 rounded-full bg-sky-500/20 border border-sky-500/45 text-sky-200 text-xs font-medium inline-flex items-center gap-1 disabled:opacity-35 disabled:cursor-not-allowed hover:bg-sky-500/30 transition"
                    title="在任务进行中实时插入补充信息（Enter）"
                  >
                    <ArrowUp className="w-3.5 h-3.5" />
                    <span>插入</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={onCancel}
                  className="h-8 px-3.5 rounded-full bg-rose-500/20 border border-rose-500/40 text-rose-200 text-xs font-medium flex items-center gap-1.5 hover:bg-rose-500/30 transition"
                >
                  <Square className="w-3 h-3 fill-current" /> 停止
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={!prompt.trim() && attachedFiles.length === 0}
                onClick={handleSendWithAttachments}
                className="w-8 h-8 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] flex items-center justify-center disabled:opacity-35 disabled:cursor-not-allowed hover:opacity-90 transition"
                title="发送执行"
              >
                <ArrowUp className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
