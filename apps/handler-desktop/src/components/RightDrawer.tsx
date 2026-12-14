import React, { useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  AlertCircle,
  Award,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  FileCode2,
  FileImage,
  FileJson,
  FilePlus2,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  GitBranch,
  Layers,
  Minimize2,
  RefreshCw,
  Terminal,
  X,
} from "lucide-react";
import { createWorkspaceEntry, openLocalPath } from "../api/bridge";
import type {
  ActivityLogEntry,
  CapabilityKind,
  DrawerTab,
  ExecutionStepRecord,
  ExternalAgentStatusDto,
  ResearchGraph,
  RunContextUsage,
  SessionCapabilityRecord,
  StepKind,
  SubagentSummaryDto,
  TaskStreamEvent,
  TeamRoomStatus,
  WorkspaceFileDto,
} from "../types/handler";
import {
  BackgroundTasksDockedPanel,
  type BackgroundTaskItem,
} from "./BackgroundTasksDrawer";
import { AgentBrandIcon } from "./BrandIcons";
import { InteractivePtyTerminal } from "./InteractivePtyTerminal";
import { ResearchGraphView } from "./ResearchGraphView";
import { SubagentsDockedPanel } from "./SubagentDrawer";

interface RightDrawerProps {
  open: boolean;
  width?: number;
  isResizing?: boolean;
  drawerRef?: React.RefObject<HTMLElement | null>;
  activeTab: DrawerTab;
  onSelectTab: (tab: DrawerTab) => void;
  workspacePath: string;
  runId?: string | null;
  selectedHostEnv?: string;
  workspaceFiles: WorkspaceFileDto[];
  activeFilePath?: string | null;
  onOpenWorkspaceFile?: (relPath: string) => void;
  graph: ResearchGraph | null;
  taskStreamEvents?: TaskStreamEvent[];
  logs: ActivityLogEntry[];
  terminalOutput: string;
  contextUsage?: RunContextUsage | null;
  compactingContext?: boolean;
  onCompactContext?: () => Promise<void>;
  externalAgents?: ExternalAgentStatusDto[];
  subagents?: SubagentSummaryDto[];
  onRefreshSubagents?: () => void;
  backgroundTasks?: BackgroundTaskItem[];
  onRefreshBackgroundTasks?: () => void;
  onOpenBackgroundTask?: (item: BackgroundTaskItem) => void;
  onCancelBackgroundTask?: (taskId: string) => void;
  sessionCapabilities?: SessionCapabilityRecord[];
  executionSteps?: ExecutionStepRecord[];
  focusedNodeId?: string | null;
  onFocusGraphNode?: (nodeId: string) => void;
  teamStatus: TeamRoomStatus;
  operatorName: string;
  onRefreshGraph: () => Promise<void>;
  onRefreshFiles: () => Promise<void>;
  onStatusToast: (msg: string) => void;
}

type OverviewSection = "usage" | "results" | "steps" | "deliverables" | "subagents";

interface WorkspaceTreeNode {
  name: string;
  relPath: string;
  isDir: boolean;
  sizeBytes: number;
  children: WorkspaceTreeNode[];
}

interface PlanStepEntry {
  id: string;
  globalSeq: number;
  phase: string;
  stepKind: StepKind;
  title: string;
  detail: string;
  status: "done" | "running" | "error" | "pending";
  elapsedMs?: number | null;
  evidencePath?: string | null;
  nodeId?: string;
}

const STEP_KIND_META: Record<StepKind, { label: string; cls: string }> = {
  plan: { label: "plan", cls: "bg-slate-500/20 text-slate-300" },
  recon: { label: "recon", cls: "bg-cyan-500/20 text-cyan-300" },
  action: { label: "action", cls: "bg-sky-500/20 text-sky-300" },
  exploit: { label: "exploit", cls: "bg-orange-500/20 text-orange-300" },
  verify: { label: "verify", cls: "bg-indigo-500/20 text-indigo-300" },
  pivot: { label: "pivot", cls: "bg-amber-500/20 text-amber-300" },
  verdict: { label: "verdict", cls: "bg-emerald-500/20 text-emerald-300" },
};

const CAPABILITY_KIND_META: Record<
  CapabilityKind,
  { icon: string; title: string; cls: string }
> = {
  credential: {
    icon: "🔑",
    title: "凭证/Token",
    cls: "bg-amber-500/15 border-amber-500/35 text-amber-200",
  },
  file_read: {
    icon: "📂",
    title: "文件读取",
    cls: "bg-cyan-500/15 border-cyan-500/35 text-cyan-200",
  },
  file_write: {
    icon: "✏️",
    title: "文件写入",
    cls: "bg-sky-500/15 border-sky-500/35 text-sky-200",
  },
  endpoint: {
    icon: "🌐",
    title: "敏感端点",
    cls: "bg-indigo-500/15 border-indigo-500/35 text-indigo-200",
  },
  secret: {
    icon: "🧩",
    title: "密钥/算法",
    cls: "bg-purple-500/15 border-purple-500/35 text-purple-200",
  },
  rce: {
    icon: "💻",
    title: "代码执行",
    cls: "bg-rose-500/15 border-rose-500/35 text-rose-200",
  },
};

function inferStepKind(rawKind: string, title: string): StepKind {
  const k = (rawKind || "").toLowerCase();
  const t = (title || "").toLowerCase();
  if (k === "plan" || k === "recon" || k === "action" || k === "exploit" || k === "verify" || k === "pivot" || k === "verdict") {
    return k as StepKind;
  }
  if (k === "verdict" || t.includes("flag") || t.includes("战果") || t.includes("confirmed")) return "verdict";
  if (k === "lesson" || t.includes("pivot") || t.includes("思路切换") || t.includes("死胡同")) return "pivot";
  if (t.includes("验证") || t.includes("verify") || t.includes("解锁能力") || k === "observer") return "verify";
  if (t.includes("利用") || t.includes("exploit") || t.includes("sqlmap") || t.includes("payload") || t.includes("脚本")) return "exploit";
  if (k === "explore" || t.includes("探测") || t.includes("扫描") || t.includes("指纹") || t.includes("信息收集") || k === "surface") return "recon";
  if (k === "hypothesis" || t.includes("计划") || t.includes("scope")) return "plan";
  return "action";
}

function isNarrationNoise(title: string): boolean {
  const t = title.trim();
  if (!t) return true;
  if (
    t.startsWith("Worker 又早停") ||
    t.startsWith("我需要") ||
    t.startsWith("让我先") ||
    t.startsWith("接下来我") ||
    t.includes("误判登录")
  ) {
    return true;
  }
  const low = t.toLowerCase();
  // Filter pure internal workspace housekeeping from Execution Plan
  if (
    low === "探索目录: ." ||
    low === "探索目录: artifacts" ||
    low === "探索目录: scratch" ||
    low === "探索目录: reports" ||
    low.startsWith("探索目录: artifacts/run_") ||
    low.endsWith("workspace.toml") ||
    (low.startsWith("读取文件:") && low.includes("worker_") && low.endsWith(".log")) ||
    low.startsWith("查询后台任务:")
  ) {
    return true;
  }
  return false;
}

const CANONICAL_PHASE_ORDER = [
  "侦察与攻击面",
  "分析与执行",
  "漏洞利用与串联",
  "验证与裁决",
  "思路切换",
  "报告汇总",
];

function stepBatchFamily(step: PlanStepEntry): { key: string; label: string } | null {
  const t = step.title.trim();
  const low = t.toLowerCase();
  if (low.includes("kali_http_request") || /^http\s+(get|post|put|delete|head|options|patch)\b/i.test(t)) {
    return { key: "http_probe", label: "HTTP 请求探测" };
  }
  if (low.startsWith("读取文件:") || low.startsWith("read:")) {
    return { key: "file_read", label: "文件读取" };
  }
  if (low.startsWith("探索目录:") || low.startsWith("glob:") || low.startsWith("grep:")) {
    return { key: "dir_search", label: "目录与检索" };
  }
  if (low.startsWith("执行命令:")) {
    return { key: "shell_exec", label: "Shell 命令执行" };
  }
  return null;
}

type PlanDisplayRow =
  | { kind: "single"; step: PlanStepEntry }
  | {
      kind: "batch";
      id: string;
      familyLabel: string;
      steps: PlanStepEntry[];
      doneCount: number;
      errorCount: number;
      runningCount: number;
      avgMs: number | null;
      stepKind: StepKind;
    };

function foldConsecutivePlanSteps(steps: PlanStepEntry[]): PlanDisplayRow[] {
  const rows: PlanDisplayRow[] = [];
  let i = 0;
  while (i < steps.length) {
    const fam = stepBatchFamily(steps[i]);
    if (!fam) {
      rows.push({ kind: "single", step: steps[i] });
      i += 1;
      continue;
    }
    let j = i + 1;
    while (j < steps.length) {
      const nextFam = stepBatchFamily(steps[j]);
      if (!nextFam || nextFam.key !== fam.key) break;
      j += 1;
    }
    const slice = steps.slice(i, j);
    if (slice.length === 1) {
      rows.push({ kind: "single", step: slice[0] });
    } else {
      const doneCount = slice.filter((s) => s.status === "done").length;
      const errorCount = slice.filter((s) => s.status === "error").length;
      const runningCount = slice.filter((s) => s.status === "running").length;
      const durations = slice.map((s) => s.elapsedMs).filter((ms): ms is number => typeof ms === "number");
      const avgMs =
        durations.length > 0
          ? Math.round(durations.reduce((a, b) => a + b, 0) / durations.length)
          : null;
      rows.push({
        kind: "batch",
        id: `batch_${slice[0].id}_${slice.length}`,
        familyLabel: fam.label,
        steps: slice,
        doneCount,
        errorCount,
        runningCount,
        avgMs,
        stepKind: slice[0].stepKind,
      });
    }
    i = j;
  }
  return rows;
}

function phaseLabelZh(phase: string): string {
  const p = (phase || "").toLowerCase();
  if (p.includes("recon") || p.includes("scope") || p.includes("surface")) return "侦察与攻击面";
  if (p.includes("exploit") || p.includes("chain")) return "漏洞利用与串联";
  if (p.includes("jev") || p.includes("verif") || p.includes("confirm")) return "验证与裁决";
  if (p.includes("pivot")) return "思路切换";
  if (p.includes("report")) return "报告汇总";
  return "分析与执行";
}

function buildWorkspaceTree(files: WorkspaceFileDto[]): WorkspaceTreeNode[] {
  const root: WorkspaceTreeNode = {
    name: "",
    relPath: "",
    isDir: true,
    sizeBytes: 0,
    children: [],
  };

  for (const f of files) {
    const clean = f.relative_path.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    if (!clean) continue;
    const parts = clean.split("/");
    let cur = root;
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      const isLast = i === parts.length - 1;
      const rel = parts.slice(0, i + 1).join("/");
      let child = cur.children.find((c) => c.name === part);
      if (!child) {
        child = {
          name: part,
          relPath: rel,
          isDir: isLast ? f.is_dir : true,
          sizeBytes: isLast ? f.size_bytes : 0,
          children: [],
        };
        cur.children.push(child);
      } else if (isLast && !f.is_dir) {
        child.isDir = false;
        child.sizeBytes = f.size_bytes;
      }
      cur = child;
    }
  }

  const sortRec = (nodes: WorkspaceTreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    });
    for (const n of nodes) {
      if (n.children.length > 0) sortRec(n.children);
    }
  };
  sortRec(root.children);
  return root.children;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function fileIconForName(name: string): React.ReactNode {
  const low = name.toLowerCase();
  if (low.endsWith(".json") || low.endsWith(".yaml") || low.endsWith(".yml") || low.endsWith(".toml")) {
    return <FileJson className="w-3.5 h-3.5 text-amber-300 shrink-0" />;
  }
  if (low.endsWith(".png") || low.endsWith(".jpg") || low.endsWith(".jpeg") || low.endsWith(".svg") || low.endsWith(".webp")) {
    return <FileImage className="w-3.5 h-3.5 text-emerald-300 shrink-0" />;
  }
  if (low.endsWith(".md") || low.endsWith(".txt") || low.endsWith(".log")) {
    return <FileText className="w-3.5 h-3.5 text-sky-300 shrink-0" />;
  }
  return <FileCode2 className="w-3.5 h-3.5 text-indigo-300 shrink-0" />;
}

export const RightDrawer: React.FC<RightDrawerProps> = React.memo(({
  open,
  width = 360,
  isResizing = false,
  drawerRef,
  activeTab,
  onSelectTab,
  workspacePath,
  runId,
  selectedHostEnv = "host_local",
  workspaceFiles,
  activeFilePath = null,
  onOpenWorkspaceFile,
  graph,
  taskStreamEvents = [],
  logs,
  terminalOutput,
  contextUsage = null,
  compactingContext = false,
  onCompactContext,
  externalAgents = [],
  subagents = [],
  onRefreshSubagents,
  backgroundTasks = [],
  onRefreshBackgroundTasks,
  onOpenBackgroundTask,
  onCancelBackgroundTask,
  sessionCapabilities = [],
  executionSteps = [],
  focusedNodeId = null,
  onFocusGraphNode,
  teamStatus,
  operatorName,
  onRefreshGraph,
  onRefreshFiles,
  onStatusToast,
}) => {
  const [openSections, setOpenSections] = useState<Record<OverviewSection, boolean>>({
    usage: true,
    results: true,
    steps: true,
    deliverables: true,
    subagents: false,
  });
  const [expandedDirs, setExpandedDirs] = useState<Record<string, boolean>>({
    artifacts: true,
    uploads: true,
    reports: true,
    scratch: true,
  });
  const [terminalSubMode, setTerminalSubMode] = useState<"pty" | "stream">("pty");
  const [creatingKind, setCreatingKind] = useState<"file" | "dir" | null>(null);
  const [createDraft, setCreateDraft] = useState("");
  const [expandedStepId, setExpandedStepId] = useState<string | null>(null);
  const [expandedBatchIds, setExpandedBatchIds] = useState<Record<string, boolean>>({});
  const [expandedPhases, setExpandedPhases] = useState<Record<string, boolean>>({});
  const [showAllDeliverables, setShowAllDeliverables] = useState(false);

  const fileTree = useMemo(() => buildWorkspaceTree(workspaceFiles), [workspaceFiles]);

  const terminalLines = useMemo(() => {
    const lines: string[] = [];
    const live = terminalOutput.trim();
    if (live) {
      lines.push(...live.split("\n"));
    }

    // Hydrate from live taskStreamEvents (shell, MCP, subagent, container outputs) when live stream is sparse
    const seenStepIds = new Set<string>();
    for (const ev of taskStreamEvents) {
      if (ev.event === "step_group_updated") {
        for (const item of ev.items) {
          if (seenStepIds.has(item.id) && item.status === "running") continue;
          seenStepIds.add(item.id);
          const statusTag =
            item.status === "error" ||
            item.status === "failed" ||
            item.status === "timed_out" ||
            item.status === "cancelled" ||
            item.status === "unknown" ||
            (item.exit_code != null && item.exit_code !== 0)
              ? item.status === "timed_out"
                ? "TIMEOUT"
                : item.status === "cancelled"
                  ? "CANCEL"
                  : item.status === "unknown"
                    ? "UNKNOWN"
                    : "ERR"
              : item.status === "running"
                ? "RUN"
                : "OK";
          const ms = item.elapsed_ms ? ` (${item.elapsed_ms}ms)` : "";
          const header = `[${statusTag}] ${item.title}${ms}`;
          if (!live || !live.includes(item.title)) {
            lines.push(header);
            if (item.output_preview) {
              const previewLines = item.output_preview.split("\n").slice(0, 14);
              for (const pl of previewLines) {
                lines.push(`  ${pl}`);
              }
            }
          }
        }
      }
    }

    // Hydrate from persisted graph node execution traces for reloaded/completed runs
    if (lines.length === 0 && graph?.nodes?.length) {
      for (const node of graph.nodes) {
        let trace: Array<{
          kind?: string;
          title?: string;
          command?: string;
          status?: string;
          exit_code?: number | null;
          elapsed_ms?: number | null;
          output_preview?: string | null;
        }> = [];
        if (node.metadata_json) {
          try {
            const parsed = JSON.parse(node.metadata_json) as {
              execution_trace?: typeof trace;
            };
            if (Array.isArray(parsed?.execution_trace)) {
              trace = parsed.execution_trace;
            }
          } catch {
            // ignore malformed metadata_json
          }
        }
        if (trace.length > 0) {
          lines.push(`=== ${node.title} ===`);
          for (const tr of trace) {
            const cmd = tr.command
              ? `$ ${tr.command}`
              : `[${tr.kind || "step"}] ${tr.title || ""}`;
            const statusTag =
              tr.status === "error" || (tr.exit_code != null && tr.exit_code !== 0)
                ? "ERR"
                : "OK";
            lines.push(`[${statusTag}] ${cmd}${tr.elapsed_ms ? ` (${tr.elapsed_ms}ms)` : ""}`);
            if (tr.output_preview) {
              for (const pl of tr.output_preview.split("\n").slice(0, 12)) {
                lines.push(`  ${pl}`);
              }
            }
          }
        }
      }
    }

    if (lines.length === 0) {
      return ["$ 暂无 Agent 执行输出，运行任务或委派子智能体后将实时流式输出于此..."];
    }
    return lines.slice(-2000);
  }, [terminalOutput, taskStreamEvents, graph]);

  const deliverables = useMemo(
    () =>
      workspaceFiles.filter(
        (f) =>
          !f.is_dir &&
          (f.relative_path.startsWith("artifacts/") ||
            f.relative_path.startsWith("reports/") ||
            f.relative_path.startsWith("scratch/") ||
            f.relative_path.endsWith(".md") ||
            f.relative_path.endsWith(".mmd") ||
            f.relative_path.endsWith(".py") ||
            f.relative_path.endsWith(".sh")),
      ),
    [workspaceFiles],
  );

  // v0.6.1 Structured Plan Steps: monotonic global_seq, accurate StepKind, narration-filtered, phase-grouped
  const planSteps = useMemo<PlanStepEntry[]>(() => {
    const out: PlanStepEntry[] = [];
    const byId = new Map<string, number>();

    // 1. Seed from persisted `execution_steps` (globally monotonic global_seq, zero duplicate #2 across turns)
    for (const st of executionSteps) {
      if (isNarrationNoise(st.title)) continue;
      const status: PlanStepEntry["status"] =
        st.status === "error" ||
        st.status === "failed" ||
        st.status === "timed_out" ||
        st.status === "cancelled" ||
        st.status === "unknown" ||
        st.status === "blocked" ||
        (st.exit_code != null && st.exit_code !== 0)
          ? "error"
          : st.status === "running"
            ? "running"
            : st.status === "pending"
              ? "pending"
              : "done";
      const entry: PlanStepEntry = {
        id: st.id,
        globalSeq: st.global_seq,
        phase: phaseLabelZh(st.phase),
        stepKind: st.step_kind,
        title: st.title.replace(/^#\d+\s*/, ""),
        detail: st.detail,
        status,
        elapsedMs: st.elapsed_ms ?? null,
        evidencePath: st.evidence_path ?? null,
        nodeId: st.node_id ?? undefined,
      };
      byId.set(entry.id, out.length);
      out.push(entry);
    }

    // 2. Merge live streaming step events
    let seqCursor = out.reduce((m, s) => Math.max(m, s.globalSeq), 0);
    for (const ev of taskStreamEvents) {
      if (ev.event === "step_group_updated") {
        for (const item of ev.items) {
          if (isNarrationNoise(item.title)) continue;
          const st: PlanStepEntry["status"] =
            item.status === "error" ||
            item.status === "blocked" ||
            (item.exit_code != null && item.exit_code !== 0)
              ? "error"
              : item.status === "running"
                ? "running"
                : item.status === "done"
                  ? "done"
                  : "pending";
          const sk = inferStepKind(item.kind || ev.label || "", item.title);
          const existingIdx = byId.get(item.id);
          const nextEntry: PlanStepEntry = {
            id: item.id,
            globalSeq: existingIdx !== undefined ? out[existingIdx].globalSeq : ++seqCursor,
            phase:
              sk === "recon"
                ? "侦察与攻击面"
                : sk === "exploit"
                  ? "漏洞利用与串联"
                  : sk === "verify" || sk === "verdict"
                    ? "验证与裁决"
                    : sk === "pivot"
                      ? "思路切换"
                      : "分析与执行",
            stepKind: sk,
            title: item.title.replace(/^#\d+\s*/, ""),
            detail: item.detail || item.output_preview || "",
            status: st,
            elapsedMs: item.elapsed_ms ?? null,
            evidencePath: item.evidence_path ?? null,
            nodeId: existingIdx !== undefined ? out[existingIdx].nodeId : undefined,
          };
          if (existingIdx !== undefined) {
            out[existingIdx] = nextEntry;
          } else {
            byId.set(item.id, out.length);
            out.push(nextEntry);
          }
        }
      }
    }

    // Reconcile orphaned running rows on completed runs
    const runIsFinished = Boolean(graph && graph.run.status !== "running");
    for (let i = 0; i < out.length; i += 1) {
      if (out[i].status !== "running") continue;
      const nextStep = out[i + 1];
      const supersededByWorker =
        out[i].title.startsWith("委派子智能体") &&
        Boolean(nextStep && nextStep.status !== "running");
      const hasLaterFinishedStep = out.slice(i + 1).some((s) => s.status === "done" || s.status === "error");
      if (supersededByWorker || runIsFinished || hasLaterFinishedStep) {
        out[i] = {
          ...out[i],
          status: supersededByWorker && nextStep ? nextStep.status : "done",
          elapsedMs: out[i].elapsedMs ?? (supersededByWorker && nextStep ? nextStep.elapsedMs : null),
        };
      }
    }

    // Fallback for legacy pre-v0.6.1 runs without `execution_steps`
    if (out.length === 0 && graph?.nodes) {
      const relevant = graph.nodes.filter(
        (n) =>
          !isNarrationNoise(n.title) &&
          (n.node_type === "surface" ||
            n.node_type === "capability" ||
            n.node_type === "finding" ||
            n.node_type === "micro_task" ||
            n.node_type === "verdict" ||
            n.node_type === "lesson" ||
            n.node_type === "hypothesis"),
      );
      relevant.forEach((n, idx) => {
        const isDone =
          graph.run.status === "completed" ||
          Boolean(n.evidence_path) ||
          n.verdict_status === "confirmed";
        const isErr = n.verdict_status === "rejected" || n.is_stale;
        const sk = inferStepKind(n.node_type, n.title);
        out.push({
          id: n.id,
          globalSeq: idx + 1,
          phase:
            sk === "recon"
              ? "侦察与攻击面"
              : sk === "exploit"
                ? "漏洞利用与串联"
                : sk === "verify" || sk === "verdict"
                  ? "验证与裁决"
                  : sk === "pivot"
                    ? "思路切换"
                    : "分析与执行",
          stepKind: sk,
          title: n.title.replace(/^#\d+\s*/, ""),
          detail: n.summary,
          status: isErr ? "error" : isDone ? "done" : graph.run.status === "running" ? "running" : "pending",
          evidencePath: n.evidence_path ?? null,
          nodeId: n.id,
        });
      });
    }

    out.sort((a, b) => a.globalSeq - b.globalSeq);
    return out;
  }, [executionSteps, taskStreamEvents, graph]);

  // Aggregate steps into canonical ordered phases (each phase appears AT MOST ONCE — zero fragmented duplicate accordions!)
  // and fold consecutive repetitive tool probes into expandable compact batch rows.
  const groupedPlanPhases = useMemo(() => {
    const bucketMap = new Map<string, PlanStepEntry[]>();
    for (const s of planSteps) {
      const list = bucketMap.get(s.phase) ?? [];
      list.push(s);
      bucketMap.set(s.phase, list);
    }
    const orderedPhases = Array.from(bucketMap.keys()).sort((a, b) => {
      const ia = CANONICAL_PHASE_ORDER.indexOf(a);
      const ib = CANONICAL_PHASE_ORDER.indexOf(b);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
    return orderedPhases.map((phase) => {
      const steps = bucketMap.get(phase) ?? [];
      return {
        key: `phase_${phase}`,
        phase,
        steps,
        rows: foldConsecutivePlanSteps(steps),
        allDone: steps.every((s) => s.status === "done"),
      };
    });
  }, [planSteps]);

  const completedStepsCount = useMemo(
    () => planSteps.filter((s) => s.status === "done").length,
    [planSteps],
  );
  const stepProgressPct =
    planSteps.length > 0
      ? Math.round((completedStepsCount / planSteps.length) * 100)
      : 0;

  const activeSubagentCount = useMemo(
    () =>
      subagents.filter((s) =>
        ["running", "queued", "active"].includes((s.status || "").toLowerCase()),
      ).length,
    [subagents],
  );
  const runningBgCount = useMemo(
    () => backgroundTasks.filter((t) => t.status === "running").length,
    [backgroundTasks],
  );

  const tabs: { id: DrawerTab; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: "overview", label: "总览", icon: <Activity className="w-3.5 h-3.5" /> },
    { id: "files", label: "文件", icon: <FolderOpen className="w-3.5 h-3.5" /> },
    { id: "graph", label: "攻击图", icon: <GitBranch className="w-3.5 h-3.5" /> },
    { id: "terminal", label: "终端", icon: <Terminal className="w-3.5 h-3.5" /> },
    {
      id: "subagents",
      label: "子智能体",
      icon: <Bot className="w-3.5 h-3.5" />,
      badge: activeSubagentCount > 0 ? activeSubagentCount : undefined,
    },
    {
      id: "background_tasks",
      label: "后台任务",
      icon: <Clock className="w-3.5 h-3.5" />,
      badge: runningBgCount > 0 ? runningBgCount : undefined,
    },
  ];

  const nodes = graph?.nodes ?? [];
  const confirmedNodes = nodes.filter(
    (n) => n.verdict_status === "confirmed" && !n.is_stale,
  );
  const needsVerifyCount = nodes.filter(
    (n) => n.verdict_status === "needs_verify" && !n.is_stale,
  ).length;
  const staleCount = nodes.filter((n) => n.is_stale).length;
  const capabilityNodes = nodes.filter(
    (n) => n.node_type === "capability" && !n.is_stale,
  );

  const usagePercent = contextUsage
    ? Math.min(100, Math.round(contextUsage.usage_ratio * 100))
    : 0;
  const usageLabel =
    contextUsage && contextUsage.used_tokens > 0 && usagePercent === 0
      ? "<1%"
      : `${usagePercent}%`;
  const usageBarPct =
    contextUsage && contextUsage.used_tokens > 0 ? Math.max(3, usagePercent) : 0;
  const formatTok = (n: number) =>
    n >= 1000 ? `${Math.round(n / 1000)}k` : `${n}`;

  const toggleSection = (key: OverviewSection) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const toggleDir = (relPath: string) => {
    setExpandedDirs((prev) => ({ ...prev, [relPath]: !prev[relPath] }));
  };

  const handleCreateEntry = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!creatingKind || !createDraft.trim() || !workspacePath) return;
    const rel = createDraft.trim().replace(/^\/+/, "");
    try {
      await createWorkspaceEntry(workspacePath, rel, creatingKind === "dir");
      setCreateDraft("");
      const kind = creatingKind;
      setCreatingKind(null);
      await onRefreshFiles();
      if (kind === "file") {
        onOpenWorkspaceFile?.(rel);
      }
      onStatusToast(`已新建${kind === "dir" ? "文件夹" : "文件"}: ${rel}`);
    } catch (err) {
      onStatusToast(`创建失败: ${String(err)}`);
    }
  };

  const renderTreeNodes = (items: WorkspaceTreeNode[], depth = 0): React.ReactNode =>
    items.map((node) => {
      const isExpanded = Boolean(expandedDirs[node.relPath]);
      const isSelected = activeFilePath === node.relPath;
      if (node.isDir) {
        return (
          <div key={node.relPath}>
            <button
              type="button"
              onClick={() => toggleDir(node.relPath)}
              style={{ paddingLeft: `${8 + depth * 14}px` }}
              className="w-full flex items-center justify-between gap-2 pr-2.5 py-1.5 rounded-full text-xs text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition text-left"
            >
              <span className="flex items-center gap-1.5 min-w-0 truncate">
                {isExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0" />
                )}
                {isExpanded ? (
                  <FolderOpen className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                ) : (
                  <Folder className="w-3.5 h-3.5 text-amber-400/80 shrink-0" />
                )}
                <span className="truncate font-medium">{node.name}</span>
              </span>
              <span className="text-[10px] font-mono text-[var(--text-muted)] shrink-0">
                {node.children.length}
              </span>
            </button>
            <AnimatePresence initial={false}>
              {isExpanded && node.children.length > 0 && (
                <motion.div
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: "auto" }}
                  exit={{ opacity: 0, height: 0 }}
                  transition={{ duration: 0.14, ease: "easeOut" }}
                  className="overflow-hidden border-l border-[var(--border-subtle)]/50 ml-3"
                >
                  {renderTreeNodes(node.children, depth + 1)}
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        );
      }

      return (
        <button
          key={node.relPath}
          type="button"
          onClick={() => onOpenWorkspaceFile?.(node.relPath)}
          style={{ paddingLeft: `${24 + depth * 14}px` }}
          className={`w-full flex items-center justify-between gap-2 pr-2.5 py-1.5 rounded-full text-xs transition text-left ${
            isSelected
              ? "bg-[var(--bg-card)] text-[var(--text-primary)] border border-[var(--border-strong)] font-medium"
              : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]/70"
          }`}
        >
          <span className="flex items-center gap-1.5 min-w-0 font-mono truncate">
            {fileIconForName(node.name)}
            <span className="truncate">{node.name}</span>
          </span>
          <span className="text-[10px] font-mono text-[var(--text-muted)] shrink-0">
            {formatBytes(node.sizeBytes)}
          </span>
        </button>
      );
    });

  const ptySessionKey = `conv:${graph?.run.id || workspacePath || "default"}`;

  return (
    <AnimatePresence initial={false}>
      {open && (
        <motion.aside
          ref={drawerRef}
          key="right-drawer"
          initial={{ width: 0, opacity: 0, x: 24 }}
          animate={{ width, opacity: 1, x: 0 }}
          exit={{ width: 0, opacity: 0, x: 24 }}
          transition={
            isResizing
              ? { duration: 0 }
              : {
                  delay: 0.03,
                  type: "spring",
                  stiffness: 360,
                  damping: 25,
                  mass: 0.88,
                }
          }
          className="shrink-0 h-full border-l border-[var(--border-subtle)] bg-[var(--bg-canvas)] flex flex-col overflow-hidden min-w-0"
        >
          {/* Drawer Tab Header (All Capsule Pills) */}
          <div className="px-3 py-2 border-b border-[var(--border-subtle)] flex items-center gap-1 overflow-x-auto bg-[var(--bg-rail-deep)]/40 shrink-0">
            {tabs.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => onSelectTab(tab.id)}
                  className={`relative inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium whitespace-nowrap shrink-0 transition ${
                    active
                      ? "text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="chat-panel-tab-pill"
                      transition={{
                        type: "spring",
                        stiffness: 420,
                        damping: 26,
                      }}
                      className="absolute inset-0 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] -z-0"
                    />
                  )}
                  <span className="relative z-10 inline-flex items-center gap-1.5">
                    {tab.icon}
                    <span>{tab.label}</span>
                    {tab.badge != null && tab.badge > 0 && (
                      <span className="px-1.5 py-0.2 rounded-full bg-sky-500/25 text-sky-300 text-[9.5px] font-mono">
                        {tab.badge}
                      </span>
                    )}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Tab Content */}
          <div className="flex-1 min-h-0 min-w-0 overflow-hidden">
            {activeTab === "overview" && (
              <div className="h-full overflow-y-auto overflow-x-hidden p-3.5 space-y-2.5 text-xs min-w-0 max-w-full break-words">
                {/* 1. 步骤 (Antigravity Step-by-Step Plan Mode) */}
                <div className="rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => toggleSection("steps")}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between text-left hover:bg-[var(--bg-card-hover)] transition"
                  >
                    <span className="inline-flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                      <Clock className="w-3.5 h-3.5 text-sky-400" />
                      <span>执行计划与步骤</span>
                    </span>
                    <span className="inline-flex items-center gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                      <span className="px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] text-[10px] text-[var(--text-secondary)]">
                        {completedStepsCount}/{planSteps.length}
                      </span>
                      {openSections.steps ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                    </span>
                  </button>
                  {openSections.steps && (
                    <div className="px-3.5 pb-3 pt-2 border-t border-[var(--border-subtle)] space-y-2.5">
                      {planSteps.length > 0 && (
                        <div className="space-y-1">
                          <div className="flex items-center justify-between text-[10px] font-mono text-[var(--text-muted)]">
                            <span>计划进度</span>
                            <span>{stepProgressPct}%</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-sky-400 to-emerald-400 transition-all duration-300"
                              style={{ width: `${Math.max(stepProgressPct, 4)}%` }}
                            />
                          </div>
                        </div>
                      )}

                      {planSteps.length === 0 ? (
                        <div className="text-[11px] text-[var(--text-muted)] py-1">
                          发送任务后，这里将按攻防阶段分组实时展示每一步的执行进度与类型标签。
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {groupedPlanPhases.map((grp, gIdx) => {
                            const isLatestGroup = gIdx === groupedPlanPhases.length - 1;
                            const isGroupOpen =
                              expandedPhases[grp.key] !== undefined
                                ? expandedPhases[grp.key]
                                : isLatestGroup || !grp.allDone;
                            return (
                              <div
                                key={grp.key}
                                className="rounded-xl bg-[var(--bg-canvas)]/70 border border-[var(--border-subtle)] overflow-hidden"
                              >
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedPhases((prev) => ({
                                      ...prev,
                                      [grp.key]: !isGroupOpen,
                                    }))
                                  }
                                  className="w-full px-2.5 py-1.5 flex items-center justify-between text-left hover:bg-white/[0.03] transition"
                                >
                                  <span className="inline-flex items-center gap-1.5 text-[10.5px] font-semibold text-[var(--text-secondary)]">
                                    {isGroupOpen ? (
                                      <ChevronDown className="w-3 h-3" />
                                    ) : (
                                      <ChevronRight className="w-3 h-3" />
                                    )}
                                    <span>{grp.phase}</span>
                                  </span>
                                  <span className="text-[10px] font-mono text-[var(--text-muted)]">
                                    {grp.steps.filter((s) => s.status === "done").length}/{grp.steps.length}
                                  </span>
                                </button>
                                {isGroupOpen && (
                                  <div className="px-2 pb-2 pt-1 space-y-1 border-t border-[var(--border-subtle)]/60">
                                    {grp.rows.map((row) => {
                                      if (row.kind === "batch") {
                                        const isBatchOpen = Boolean(expandedBatchIds[row.id]);
                                        const kindBadge = STEP_KIND_META[row.stepKind] ?? STEP_KIND_META.action;
                                        const hasRunning = row.runningCount > 0;
                                        const hasErrOnly = row.errorCount === row.steps.length;
                                        const previewSlice = isBatchOpen ? row.steps.slice(-30) : [];
                                        const hiddenCount = Math.max(0, row.steps.length - previewSlice.length);
                                        return (
                                          <div
                                            key={row.id}
                                            className="rounded-lg bg-[var(--bg-card)]/45 border border-[var(--border-subtle)]/60 overflow-hidden"
                                          >
                                            <button
                                              type="button"
                                              onClick={() =>
                                                setExpandedBatchIds((prev) => ({
                                                  ...prev,
                                                  [row.id]: !isBatchOpen,
                                                }))
                                              }
                                              className="w-full px-2 py-1.5 flex items-center justify-between gap-2 text-left hover:bg-[var(--bg-card)]/80 transition"
                                            >
                                              <span className="inline-flex items-center gap-1.5 min-w-0">
                                                {hasRunning ? (
                                                  <span className="w-4 h-4 rounded-full bg-sky-500/20 border border-sky-400 flex items-center justify-center shrink-0">
                                                    <span className="w-1.5 h-1.5 rounded-full bg-sky-400 animate-pulse" />
                                                  </span>
                                                ) : hasErrOnly ? (
                                                  <span className="w-4 h-4 rounded-full bg-rose-500/15 border border-rose-500/40 flex items-center justify-center shrink-0">
                                                    <AlertCircle className="w-3 h-3 text-rose-400" />
                                                  </span>
                                                ) : (
                                                  <span className="w-4 h-4 rounded-full bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center shrink-0">
                                                    <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                                                  </span>
                                                )}
                                                <span className="text-[11px] font-medium text-[var(--text-primary)] truncate">
                                                  {row.familyLabel}
                                                </span>
                                                <span className="px-1.5 py-0.2 rounded-full bg-sky-500/15 text-sky-300 text-[9.5px] font-mono shrink-0">
                                                  ×{row.steps.length}
                                                </span>
                                                {row.errorCount > 0 && (
                                                  <span className="px-1.5 py-0.2 rounded-full bg-rose-500/15 text-rose-300 text-[9.5px] font-mono shrink-0">
                                                    {row.errorCount} 失败
                                                  </span>
                                                )}
                                              </span>
                                              <span className="inline-flex items-center gap-1 shrink-0">
                                                <span
                                                  className={`px-1.5 py-0.2 rounded-full text-[9.5px] font-mono ${kindBadge.cls}`}
                                                >
                                                  {kindBadge.label}
                                                </span>
                                                {row.avgMs != null && (
                                                  <span className="text-[9.5px] font-mono text-[var(--text-muted)]">
                                                    ~{row.avgMs}ms
                                                  </span>
                                                )}
                                                {isBatchOpen ? (
                                                  <ChevronDown className="w-3 h-3 text-[var(--text-muted)]" />
                                                ) : (
                                                  <ChevronRight className="w-3 h-3 text-[var(--text-muted)]" />
                                                )}
                                              </span>
                                            </button>
                                            {isBatchOpen && (
                                              <div className="px-2 pb-1.5 pt-1 space-y-0.5 border-t border-[var(--border-subtle)]/50 max-h-56 overflow-y-auto">
                                                {hiddenCount > 0 && (
                                                  <div className="text-[9.5px] font-mono text-[var(--text-muted)] px-1 py-0.5">
                                                    已省略较早的 {hiddenCount} 条同类型记录，仅展示最近 {previewSlice.length} 条
                                                  </div>
                                                )}
                                                {previewSlice.map((s) => (
                                                  <button
                                                    key={s.id}
                                                    type="button"
                                                    onClick={() => {
                                                      setExpandedStepId(expandedStepId === s.id ? null : s.id);
                                                      if (s.nodeId) onFocusGraphNode?.(s.nodeId);
                                                    }}
                                                    className="w-full text-left px-1.5 py-0.5 rounded hover:bg-[var(--bg-card)]/70 flex items-center justify-between gap-1.5 text-[10px]"
                                                  >
                                                    <span className="truncate text-[var(--text-secondary)]">
                                                      <span className="font-mono text-[9.5px] text-[var(--text-muted)] mr-1">
                                                        #{s.globalSeq}
                                                      </span>
                                                      {s.title}
                                                    </span>
                                                    <span className="font-mono text-[9px] text-[var(--text-muted)] shrink-0">
                                                      {s.status === "error" ? "ERR" : s.elapsedMs != null ? `${s.elapsedMs}ms` : "OK"}
                                                    </span>
                                                  </button>
                                                ))}
                                              </div>
                                            )}
                                          </div>
                                        );
                                      }
                                      const s = row.step;
                                      const isExpanded = expandedStepId === s.id;
                                      const kindBadge = STEP_KIND_META[s.stepKind] ?? STEP_KIND_META.action;
                                      return (
                                        <div key={s.id} className="relative flex gap-2">
                                          <div className="relative z-10 mt-1 shrink-0">
                                            {s.status === "done" ? (
                                              <span className="w-4 h-4 rounded-full bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center">
                                                <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                                              </span>
                                            ) : s.status === "running" ? (
                                              <span className="w-4 h-4 rounded-full bg-sky-500/20 border border-sky-400 flex items-center justify-center">
                                                <span className="w-1.5 h-1.5 rounded-full bg-sky-400 animate-pulse" />
                                              </span>
                                            ) : s.status === "error" ? (
                                              <span className="w-4 h-4 rounded-full bg-rose-500/15 border border-rose-500/40 flex items-center justify-center">
                                                <AlertCircle className="w-3 h-3 text-rose-400" />
                                              </span>
                                            ) : (
                                              <span className="w-4 h-4 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-center text-[9px] font-mono text-[var(--text-muted)]">
                                                {s.globalSeq}
                                              </span>
                                            )}
                                          </div>
                                          <button
                                            type="button"
                                            onClick={() => {
                                              setExpandedStepId(isExpanded ? null : s.id);
                                              if (s.nodeId) onFocusGraphNode?.(s.nodeId);
                                            }}
                                            className={`flex-1 min-w-0 text-left px-2 py-1 rounded-lg transition ${
                                              s.status === "running"
                                                ? "bg-sky-500/10 border border-sky-500/30"
                                                : "hover:bg-[var(--bg-card)]/80"
                                            }`}
                                          >
                                            <div className="flex items-center justify-between gap-1.5">
                                              <span
                                                className={`text-[11px] font-medium truncate ${
                                                  s.status === "running"
                                                    ? "shimmer-text"
                                                    : s.status === "done"
                                                      ? "text-[var(--text-primary)]"
                                                      : "text-[var(--text-secondary)]"
                                                }`}
                                              >
                                                <span className="font-mono text-[10px] text-[var(--text-muted)] mr-1">
                                                  #{s.globalSeq}
                                                </span>
                                                {s.title}
                                              </span>
                                              <span className="inline-flex items-center gap-1 shrink-0">
                                                <span
                                                  className={`px-1.5 py-0.2 rounded-full text-[9.5px] font-mono ${kindBadge.cls}`}
                                                >
                                                  {kindBadge.label}
                                                </span>
                                                {s.elapsedMs != null && (
                                                  <span className="text-[9.5px] font-mono text-[var(--text-muted)]">
                                                    {s.elapsedMs}ms
                                                  </span>
                                                )}
                                              </span>
                                            </div>
                                            {isExpanded && (s.detail || s.evidencePath) && (
                                              <div className="mt-1 space-y-1 text-[10px] text-[var(--text-secondary)] leading-relaxed break-words">
                                                {s.detail && <div>{s.detail}</div>}
                                                {s.evidencePath && (
                                                  <div
                                                    onClick={(e) => {
                                                      e.stopPropagation();
                                                      onOpenWorkspaceFile?.(s.evidencePath!);
                                                    }}
                                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-300 font-mono hover:bg-indigo-500/25 cursor-pointer"
                                                  >
                                                    📎 {s.evidencePath}
                                                  </div>
                                                )}
                                              </div>
                                            )}
                                          </button>
                                        </div>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* 2. 用量 */}
                <div className="rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => toggleSection("usage")}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between text-left hover:bg-[var(--bg-card-hover)] transition"
                  >
                    <span className="inline-flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                      <Layers className="w-3.5 h-3.5 text-sky-400" />
                      <span>用量</span>
                    </span>
                    <span className="inline-flex items-center gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                      <span>{usageLabel}</span>
                      {openSections.usage ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                    </span>
                  </button>
                  {openSections.usage && (
                    <div className="px-3.5 pb-3 pt-1 border-t border-[var(--border-subtle)] space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] min-w-0">
                        <span className="text-[var(--text-secondary)] font-mono truncate min-w-0">
                          {contextUsage
                            ? `活跃 ${formatTok(contextUsage.used_tokens)} / ${formatTok(contextUsage.max_ctx)}`
                            : "未关联运行上下文"}
                        </span>
                        {onCompactContext && (
                          <button
                            type="button"
                            disabled={!contextUsage || compactingContext}
                            onClick={() => void onCompactContext()}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[11px] text-[var(--text-primary)] hover:border-[var(--border-strong)] disabled:opacity-45 transition shrink-0"
                          >
                            <Minimize2 className="w-3 h-3" />
                            <span>{compactingContext ? "压缩中..." : "压缩上下文"}</span>
                          </button>
                        )}
                      </div>
                      <div className="h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all ${
                            usagePercent >= 85
                              ? "bg-rose-400"
                              : usagePercent >= 65
                                ? "bg-amber-400"
                                : "bg-sky-400"
                          }`}
                          style={{ width: `${usageBarPct}%` }}
                        />
                      </div>
                      {contextUsage && (
                        <>
                          <div className="grid grid-cols-3 gap-1.5 text-[10px] font-mono text-[var(--text-muted)]">
                            <div className="min-w-0 px-2.5 py-1.5 rounded-xl bg-[var(--bg-canvas)]">
                              <div className="truncate">主模型</div>
                              <div className="text-[var(--text-primary)] truncate">
                                {formatTok(contextUsage.main_model_tokens)}
                              </div>
                            </div>
                            <div className="min-w-0 px-2.5 py-1.5 rounded-xl bg-[var(--bg-canvas)]">
                              <div className="truncate">JEV 裁决</div>
                              <div className="text-[var(--text-primary)] truncate">
                                {formatTok(contextUsage.jev_tokens)}
                              </div>
                            </div>
                            <div className="min-w-0 px-2.5 py-1.5 rounded-xl bg-[var(--bg-canvas)]">
                              <div className="truncate">MCP 摘要</div>
                              <div className="text-[var(--text-primary)] truncate">
                                {formatTok(contextUsage.mcp_tokens)}
                              </div>
                            </div>
                          </div>
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-[var(--text-muted)] min-w-0">
                            <span className="truncate">
                              累计算力: {formatTok(contextUsage.cumulative_tokens ?? contextUsage.used_tokens)}
                            </span>
                            <span className="truncate">
                              已折叠: {contextUsage.folded_message_count ?? 0} 条 · 压缩 {contextUsage.compaction_count} 次
                            </span>
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </div>

                {/* 3. 战果与能力 (v0.6.1 双层联动: 上半区 Capabilities Backpack + 下半区 Confirmed Findings) */}
                <div className="rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => toggleSection("results")}
                    className="w-full px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-1.5 text-left hover:bg-[var(--bg-card-hover)] transition"
                  >
                    <span className="inline-flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                      <Award className="w-3.5 h-3.5 text-emerald-400" />
                      <span>战果与能力</span>
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span className="px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-300 font-mono text-[10px]">
                        能力 {Math.max(sessionCapabilities.length, capabilityNodes.length)}
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 font-mono text-[10px]">
                        Confirmed {confirmedNodes.length}
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 font-mono text-[10px]">
                        Verify {needsVerifyCount}
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 font-mono text-[10px]">
                        Stale {staleCount}
                      </span>
                      {openSections.results ? (
                        <ChevronDown className="w-3.5 h-3.5 text-[var(--text-muted)]" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 text-[var(--text-muted)]" />
                      )}
                    </span>
                  </button>
                  {openSections.results && (
                    <div className="px-3.5 pb-3 pt-2 border-t border-[var(--border-subtle)] space-y-3">
                      {/* 上半区：已解锁能力背包 (Capabilities Backpack) */}
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-[10.5px] font-medium text-[var(--text-muted)]">
                          <span>已解锁能力背包 (Capabilities)</span>
                          <span className="font-mono text-[10px]">自动同步压缩锚点</span>
                        </div>
                        {sessionCapabilities.length === 0 && capabilityNodes.length === 0 ? (
                          <div className="text-[11px] text-[var(--text-muted)]">
                            运行探测后，JEV 防幻觉模块将自动提取凭证、文件读边界、端点、密钥与 RCE 能力点亮于此。
                          </div>
                        ) : (
                          <div className="flex flex-wrap gap-1.5">
                            {sessionCapabilities.map((cap) => {
                              const meta = CAPABILITY_KIND_META[cap.kind] ?? CAPABILITY_KIND_META.endpoint;
                              const linkedNode = nodes.find((n) => n.capability_id === cap.id);
                              const vState =
                                cap.verification_state ??
                                (cap.verified_by_jev && cap.jev_verdict_id
                                  ? "jev_verified"
                                  : cap.evidence_sha256
                                    ? "artifact_readable"
                                    : "reported");
                              const vBadge =
                                vState === "jev_verified"
                                  ? { text: "JEV 已裁决", cls: "bg-emerald-500/20 text-emerald-200 border-emerald-500/40" }
                                  : vState === "needs_reverify"
                                    ? { text: "需重验", cls: "bg-rose-500/20 text-rose-200 border-rose-500/40" }
                                    : vState === "artifact_readable"
                                      ? { text: "证据可读", cls: "bg-sky-500/20 text-sky-200 border-sky-500/40" }
                                      : { text: "已上报", cls: "bg-zinc-500/20 text-zinc-300 border-zinc-500/35" };
                              const hashShort = cap.evidence_sha256
                                ? ` · sha256:${cap.evidence_sha256.slice(0, 10)}`
                                : "";
                              const verdictShort = cap.jev_verdict_id
                                ? ` · verdict:${cap.jev_verdict_id}`
                                : "";
                              return (
                                <button
                                  key={cap.id}
                                  type="button"
                                  onClick={() => {
                                    if (linkedNode) {
                                      onFocusGraphNode?.(linkedNode.id);
                                    } else if (cap.evidence_path) {
                                      onOpenWorkspaceFile?.(cap.evidence_path);
                                    }
                                  }}
                                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] transition hover:brightness-110 max-w-full ${meta.cls}`}
                                  title={`${meta.title} · 状态: ${vBadge.text} · 证据: ${cap.evidence_path || "无"}${hashShort}${verdictShort}`}
                                >
                                  <span>{meta.icon}</span>
                                  <span className="truncate">{cap.label}</span>
                                  <span
                                    className={`px-1.5 py-0 rounded-full border text-[9px] font-medium shrink-0 ${vBadge.cls}`}
                                  >
                                    {vBadge.text}
                                  </span>
                                </button>
                              );
                            })}
                            {capabilityNodes
                              .filter(
                                (cn) =>
                                  !sessionCapabilities.some(
                                    (sc) => cn.capability_id === sc.id || cn.title.includes(sc.label),
                                  ),
                              )
                              .map((cap) => (
                                <button
                                  key={cap.id}
                                  type="button"
                                  onClick={() => onFocusGraphNode?.(cap.id)}
                                  className="px-2.5 py-1 rounded-full bg-indigo-500/15 border border-indigo-500/35 text-indigo-200 text-[11px] hover:bg-indigo-500/25 transition truncate max-w-full"
                                  title="点击定位至因果攻击图"
                                >
                                  {cap.title}
                                </button>
                              ))}
                          </div>
                        )}
                      </div>

                      {/* 下半区：已确认战果 (Confirmed Findings) */}
                      <div className="pt-2 border-t border-[var(--border-subtle)]/70 space-y-1.5">
                        <div className="text-[10.5px] font-medium text-[var(--text-muted)]">
                          已确认战果 (Findings)
                        </div>
                        {confirmedNodes.length === 0 ? (
                          <div className="text-[11px] text-[var(--text-muted)]">
                            暂无经 JEV 核验通过的 Confirmed 战果。
                          </div>
                        ) : (
                          <div className="space-y-1.5">
                            {confirmedNodes.map((c) => (
                              <div
                                key={c.id}
                                className="p-2 rounded-xl bg-emerald-500/8 border border-emerald-500/30 flex items-start justify-between gap-2"
                              >
                                <button
                                  type="button"
                                  onClick={() => onFocusGraphNode?.(c.id)}
                                  className="min-w-0 flex-1 text-left"
                                  title="点击同步高亮攻击图节点"
                                >
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <span className="text-[11.5px] font-semibold text-emerald-200 truncate">
                                      {c.title}
                                    </span>
                                    <span
                                      className={`px-1.5 py-0 rounded-full border text-[9px] shrink-0 ${
                                        c.verification_state === "needs_reverify"
                                          ? "bg-rose-500/20 border-rose-500/40 text-rose-200"
                                          : c.verification_state === "jev_verified" || c.jev_verdict_id
                                            ? "bg-emerald-500/20 border-emerald-500/40 text-emerald-200"
                                            : c.verification_state === "artifact_readable" || c.evidence_sha256
                                              ? "bg-sky-500/20 border-sky-500/40 text-sky-200"
                                              : "bg-zinc-500/20 border-zinc-500/35 text-zinc-300"
                                      }`}
                                      title={
                                        c.evidence_sha256
                                          ? `sha256:${c.evidence_sha256.slice(0, 12)}${c.jev_verdict_id ? ` · ${c.jev_verdict_id}` : ""}`
                                          : undefined
                                      }
                                    >
                                      {c.verification_state === "needs_reverify"
                                        ? "需重验"
                                        : c.verification_state === "jev_verified" || c.jev_verdict_id
                                          ? "JEV 已裁决"
                                          : c.verification_state === "artifact_readable" || c.evidence_sha256
                                            ? "证据可读"
                                            : "已上报"}
                                    </span>
                                  </div>
                                  <div className="text-[10px] text-[var(--text-secondary)] line-clamp-2 mt-0.5">
                                    {c.summary}
                                  </div>
                                </button>
                                {c.evidence_path && (
                                  <button
                                    type="button"
                                    onClick={() => onOpenWorkspaceFile?.(c.evidence_path!)}
                                    className="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-200 text-[10px] font-mono shrink-0 hover:bg-emerald-500/30 transition"
                                    title={c.evidence_path}
                                  >
                                    证据
                                  </button>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                {/* 4. 交付物 */}
                <div className="rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => toggleSection("deliverables")}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between text-left hover:bg-[var(--bg-card-hover)] transition"
                  >
                    <span className="inline-flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                      <FileCode2 className="w-3.5 h-3.5 text-indigo-300" />
                      <span>交付物</span>
                    </span>
                    <span className="inline-flex items-center gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                      <span>{deliverables.length}</span>
                      {openSections.deliverables ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                    </span>
                  </button>
                  {openSections.deliverables && (
                    <div className="px-3.5 pb-3 pt-1.5 border-t border-[var(--border-subtle)] space-y-1">
                      {deliverables.length === 0 ? (
                        <div className="text-[11px] text-[var(--text-muted)]">
                          暂无 PoC 脚本或报告交付物。
                        </div>
                      ) : (
                        <>
                          {(showAllDeliverables ? deliverables : deliverables.slice(0, 8)).map((f) => (
                            <button
                              key={f.relative_path}
                              type="button"
                              onClick={() => onOpenWorkspaceFile?.(f.relative_path)}
                              className="w-full min-w-0 overflow-hidden flex items-center justify-between gap-2 px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] text-[11px] font-mono transition text-left"
                            >
                              <span className="min-w-0 flex-1 truncate text-[var(--text-primary)]">
                                {f.relative_path}
                              </span>
                              <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                                {formatBytes(f.size_bytes)}
                              </span>
                            </button>
                          ))}
                          {deliverables.length > 8 && (
                            <button
                              type="button"
                              onClick={() => setShowAllDeliverables((v) => !v)}
                              className="w-full py-1 rounded-full text-[10px] text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-canvas)] transition"
                            >
                              {showAllDeliverables
                                ? "收起交付物列表"
                                : `展开其余 ${deliverables.length - 8} 项交付物`}
                            </button>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </div>

                {/* 5. 子智能体 */}
                <div className="rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => toggleSection("subagents")}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between text-left hover:bg-[var(--bg-card-hover)] transition"
                  >
                    <span className="inline-flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                      <Bot className="w-3.5 h-3.5 text-emerald-300" />
                      <span>子智能体</span>
                    </span>
                    <span className="inline-flex items-center gap-2 text-[11px] font-mono text-[var(--text-muted)]">
                      <span>
                        {externalAgents.filter((a) => a.installed && a.enabled).length} 在线
                      </span>
                      {openSections.subagents ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                    </span>
                  </button>
                  {openSections.subagents && (
                    <div className="px-3.5 pb-3 pt-1.5 border-t border-[var(--border-subtle)] space-y-1.5">
                      {externalAgents
                        .filter((a) => a.enabled)
                        .slice(0, 8)
                        .map((a) => (
                          <div
                            key={a.id}
                            className="flex items-center justify-between px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[11px]"
                          >
                            <span className="flex items-center gap-2 min-w-0">
                              <AgentBrandIcon id={a.id} size={16} />
                              <span className="text-[var(--text-primary)] truncate">
                                {a.label}
                              </span>
                            </span>
                            <span className="flex items-center gap-1.5 shrink-0 font-mono text-[10px]">
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  a.installed ? "bg-emerald-400" : "bg-zinc-500"
                                }`}
                              />
                              <span className="text-[var(--text-muted)]">
                                {a.gateway_bound ? a.bound_model || ":6520" : a.exec_env}
                              </span>
                            </span>
                          </div>
                        ))}
                      {logs.length > 0 && (
                        <div className="pt-1 text-[10px] font-mono text-[var(--text-muted)] truncate">
                          最近心跳：{logs[0].title} ({logs[0].timestamp})
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ClawsGO-style File Explorer (clicking a file opens the dedicated split Editor Pane!) */}
            {activeTab === "files" && (
              <div className="h-full flex flex-col min-h-0">
                <div className="px-3.5 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between gap-2 shrink-0">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
                      文件 ({workspaceFiles.length})
                    </div>
                    {workspacePath && (
                      <div
                        className="text-[10px] font-mono text-[var(--text-muted)] truncate"
                        title={workspacePath}
                      >
                        {workspacePath}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => {
                        setCreatingKind("file");
                        setCreateDraft("");
                      }}
                      className="p-1.5 rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
                      title="新建文件"
                    >
                      <FilePlus2 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setCreatingKind("dir");
                        setCreateDraft("");
                      }}
                      className="p-1.5 rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
                      title="新建文件夹"
                    >
                      <FolderPlus className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => void onRefreshFiles()}
                      className="p-1.5 rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
                      title="刷新目录"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                    </button>
                    {workspacePath && (
                      <button
                        type="button"
                        onClick={() =>
                          void openLocalPath(workspacePath).catch((e) =>
                            onStatusToast(`打开目录失败: ${String(e)}`),
                          )
                        }
                        className="p-1.5 rounded-full text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)] transition"
                        title="在文件管理器中打开"
                      >
                        <FolderOpen className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                {creatingKind && (
                  <form
                    onSubmit={(e) => void handleCreateEntry(e)}
                    className="px-3 py-2 border-b border-[var(--border-subtle)] bg-[var(--bg-rail-deep)]/40 flex items-center gap-1.5 shrink-0"
                  >
                    <input
                      autoFocus
                      value={createDraft}
                      onChange={(e) => setCreateDraft(e.target.value)}
                      placeholder={
                        creatingKind === "dir"
                          ? "输入文件夹名 (如 notes)"
                          : "输入文件路径 (如 exp.py)"
                      }
                      className="flex-1 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[11px] font-mono text-[var(--text-primary)] outline-none focus:border-[var(--border-strong)]"
                    />
                    <button
                      type="submit"
                      className="px-2.5 py-1 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-[10px] font-medium"
                    >
                      创建
                    </button>
                    <button
                      type="button"
                      onClick={() => setCreatingKind(null)}
                      className="p-1 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  </form>
                )}

                <div className="flex-1 min-h-0 overflow-y-auto p-2 space-y-0.5">
                  {fileTree.length === 0 ? (
                    <div className="p-4 text-center text-xs text-[var(--text-muted)]">
                      当前工作区暂无文件，点击上方图标新建文件或运行任务。
                    </div>
                  ) : (
                    renderTreeNodes(fileTree, 0)
                  )}
                </div>
              </div>
            )}

            {activeTab === "graph" && (
              <ResearchGraphView
                workspacePath={workspacePath}
                graph={graph}
                focusedNodeId={focusedNodeId}
                teamStatus={teamStatus}
                operatorName={operatorName}
                onRefreshGraph={onRefreshGraph}
                onStatusToast={onStatusToast}
              />
            )}

            {/* Real Interactive PTY Terminal + Agent Stream Toggle */}
            {activeTab === "terminal" && (
              <div className="h-full flex flex-col bg-[#111113] min-h-0">
                <div className="px-3 py-2 border-b border-white/10 flex items-center justify-between gap-2 shrink-0">
                  <div className="inline-flex items-center gap-1 p-0.5 rounded-full bg-white/5 border border-white/10">
                    <button
                      type="button"
                      onClick={() => setTerminalSubMode("pty")}
                      className={`px-3 py-1 rounded-full text-[11px] font-medium transition ${
                        terminalSubMode === "pty"
                          ? "bg-white/15 text-zinc-100"
                          : "text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      交互终端 (PTY)
                    </button>
                    <button
                      type="button"
                      onClick={() => setTerminalSubMode("stream")}
                      className={`px-3 py-1 rounded-full text-[11px] font-medium transition ${
                        terminalSubMode === "stream"
                          ? "bg-white/15 text-zinc-100"
                          : "text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      Agent 输出流
                    </button>
                  </div>
                  <span className="text-[10px] font-mono text-zinc-500 truncate">
                    {selectedHostEnv}
                  </span>
                </div>

                {terminalSubMode === "pty" ? (
                  <div className="flex-1 min-h-0">
                    <InteractivePtyTerminal
                      sessionKey={ptySessionKey}
                      mode="workspace"
                      hostId={selectedHostEnv}
                      cwd={workspacePath}
                      onStatusToast={onStatusToast}
                    />
                  </div>
                ) : (
                  <div className="flex-1 min-h-0 overflow-y-auto p-3 space-y-0.5 font-mono text-[11.5px] leading-5 select-text">
                    {terminalLines.map((line, i) => {
                      const tone = line.startsWith("[ERR]")
                        ? "text-rose-300"
                        : line.startsWith("[OK]")
                          ? "text-emerald-300"
                          : line.startsWith("[RUN]")
                            ? "text-sky-300"
                            : line.startsWith("===")
                              ? "text-amber-300 font-semibold pt-2"
                              : line.startsWith("$ ") || line.startsWith("[MCP")
                                ? "text-cyan-300"
                                : "text-zinc-300";
                      return (
                        <div
                          key={`${i}-${line.slice(0, 16)}`}
                          className={`${tone} whitespace-pre-wrap break-all`}
                        >
                          {line || " "}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
            {activeTab === "subagents" && (
              <SubagentsDockedPanel
                subagents={subagents}
                onRefresh={onRefreshSubagents}
                onStatusToast={onStatusToast}
              />
            )}

            {activeTab === "background_tasks" && (
              <BackgroundTasksDockedPanel
                runId={runId}
                workspacePath={workspacePath}
                hostEnv={selectedHostEnv}
                tasks={backgroundTasks}
                onOpenTask={(item) => onOpenBackgroundTask?.(item)}
                onCancelTask={(tid) => onCancelBackgroundTask?.(tid)}
                onRefresh={onRefreshBackgroundTasks}
                onStatusToast={onStatusToast}
              />
            )}
          </div>
        </motion.aside>
      )}
    </AnimatePresence>
  );
});
