import React, { useCallback, useEffect, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import {
  AlertTriangle,
  Award,
  CheckCircle2,
  Code2,
  Database,
  FolderClosed,
  FolderOpen,
  GitBranch,
  Lock,
  Maximize2,
  Minimize2,
  RefreshCw,
  ShieldAlert,
  Unlock,
  XCircle,
} from "lucide-react";
import {
  branchHypothesisFromNode,
  claimGraphNode,
  distillRunToBrain,
  injectRunUserMessage,
  markNodeStale,
  releaseGraphNode,
  reviseNodeVerdict,
} from "../api/bridge";
import type {
  GraphNode,
  NodeClaimLock,
  NodeExecutionTraceEntry,
  NodeType,
  ResearchGraph,
  TeamRoomStatus,
} from "../types/handler";
import { layoutResearchGraph, parseCanvasMeta, type ResearchNodeData } from "../utils/elkLayout";
import { EvidenceDrawer } from "./EvidenceDrawer";

function nodeAccent(
  type: NodeType,
  verdict?: string | null,
  isStale?: boolean,
  canvasKind?: string,
): { border: string; badge: string; label: string } {
  if (isStale) {
    return {
      border: "border-dashed border-amber-400/80 bg-amber-500/10",
      badge: "bg-amber-500/25 text-amber-200",
      label: "STALE",
    };
  }
  if (canvasKind === "group") {
    return {
      border: "border-indigo-400/75 bg-indigo-500/12",
      badge: "bg-indigo-500/25 text-indigo-200",
      label: "大节点",
    };
  }
  if (canvasKind === "entity") {
    return {
      border: "border-cyan-400/70 bg-cyan-500/10",
      badge: "bg-cyan-500/20 text-cyan-200",
      label: "函数/对象",
    };
  }
  if (canvasKind === "data") {
    return {
      border: "border-violet-400/70 bg-violet-500/10",
      badge: "bg-violet-500/20 text-violet-200",
      label: "数据提取",
    };
  }
  if (canvasKind === "analysis" && !verdict) {
    return {
      border: "border-[var(--border-strong)] bg-[var(--bg-card)]",
      badge: "bg-sky-500/15 text-sky-300",
      label: "推演",
    };
  }
  if (type === "capability") {
    return {
      border: "border-indigo-400/70 bg-indigo-500/12",
      badge: "bg-indigo-500/25 text-indigo-200",
      label: "CAPABILITY",
    };
  }
  if (type === "finding") {
    return {
      border: "border-emerald-500/80 bg-emerald-500/14",
      badge: "bg-emerald-500/25 text-emerald-200",
      label: verdict === "confirmed" ? "FINDING · CONFIRMED" : "FINDING",
    };
  }
  if (type === "surface") {
    return {
      border: "border-cyan-400/65 bg-cyan-500/10",
      badge: "bg-cyan-500/20 text-cyan-200",
      label: "SURFACE",
    };
  }
  if (type === "lesson") {
    return {
      border: "border-amber-400/65 bg-amber-500/10",
      badge: "bg-amber-500/20 text-amber-200",
      label: "PIVOT",
    };
  }
  if (verdict === "confirmed") {
    return {
      border: "border-emerald-500/75 bg-emerald-500/10",
      badge: "bg-emerald-500/20 text-emerald-300",
      label: "CONFIRMED",
    };
  }
  if (verdict === "needs_verify") {
    return {
      border: "border-amber-500/65 bg-amber-500/10",
      badge: "bg-amber-500/20 text-amber-300",
      label: "NEEDS_VERIFY",
    };
  }
  if (verdict === "rejected") {
    return {
      border: "border-rose-500/65 bg-rose-500/10",
      badge: "bg-rose-500/20 text-rose-300",
      label: "REJECTED",
    };
  }
  return {
    border: "border-[var(--border-strong)] bg-[var(--bg-card)]",
    badge: "bg-[var(--bg-canvas)] text-[var(--text-secondary)]",
    label: type.toUpperCase(),
  };
}

function formatConciseSummary(raw: string): string {
  const s = (raw || "").trim();
  if (!s) return "";
  if (s.startsWith("{")) {
    try {
      const parsed = JSON.parse(s) as { output?: string; label?: string; exit_code?: number };
      if (typeof parsed.output === "string" && parsed.output.trim()) {
        return parsed.output
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
          .slice(0, 2)
          .join(" · ");
      }
      if (parsed.label) {
        return `${parsed.label}${parsed.exit_code != null ? ` (exit=${parsed.exit_code})` : ""}`;
      }
    } catch {
      // Truncated JSON string from legacy nodes: extract "output": "..." snippet if present
      const m = s.match(/"output"\s*:\s*"([^"]{2,180})/);
      if (m?.[1]) {
        return m[1].replace(/\\n/g, " · ").replace(/\\"/g, '"');
      }
    }
  }
  return s;
}

const ResearchNodeCard: React.FC<NodeProps<Node<ResearchNodeData>>> = React.memo(({
  data,
  selected,
}) => {
  const n = data.graphNode;
  const claim = data.claimLock;
  const traceCount = data.attachedTraces?.length ?? 0;
  const dir = data.direction ?? "DOWN";
  const targetPos = dir === "RIGHT" ? Position.Left : Position.Top;
  const sourcePos = dir === "RIGHT" ? Position.Right : Position.Bottom;

  if (data.hubKind === "root") {
    return (
      <div className="w-[268px] rounded-2xl border border-sky-400/55 bg-sky-500/12 px-3.5 py-2.5 shadow-xl">
        <div className="flex items-center justify-between gap-2 mb-1">
          <span className="px-2 py-0.5 rounded-full bg-sky-500/25 text-sky-200 text-[10px] font-mono font-semibold">
            GOAL ROOT
          </span>
          {typeof data.childCount === "number" && (
            <span className="text-[10px] font-mono text-sky-300/80">
              {data.childCount} 分支
            </span>
          )}
        </div>
        <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
          {n.title}
        </div>
        <div className="text-[10px] font-mono text-[var(--text-secondary)] truncate mt-0.5">
          {n.summary}
        </div>
        <Handle
          type="source"
          position={sourcePos}
          className="!w-2 !h-2 !bg-sky-400 !border-0"
        />
      </div>
    );
  }

  if (data.hubKind === "phase") {
    const isConfirmedPhase = n.node_type === "capability";
    const isPivotPhase = n.node_type === "lesson";
    const borderCls = isConfirmedPhase
      ? "border-emerald-500/50 bg-emerald-500/10"
      : isPivotPhase
        ? "border-amber-500/45 bg-amber-500/10"
        : "border-[var(--border-strong)] bg-[var(--bg-popover)]";
    const badgeCls = isConfirmedPhase
      ? "bg-emerald-500/20 text-emerald-300"
      : isPivotPhase
        ? "bg-amber-500/20 text-amber-300"
        : "bg-[var(--bg-card)] text-[var(--text-secondary)]";
    return (
      <div className={`w-[248px] rounded-2xl border px-3.5 py-2.5 shadow-lg ${borderCls}`}>
        <Handle
          type="target"
          position={targetPos}
          className="!w-2 !h-2 !bg-sky-400 !border-0"
        />
        <div className="flex items-center justify-between gap-2 mb-1">
          <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold ${badgeCls}`}>
            PHASE
          </span>
          {typeof data.childCount === "number" && (
            <span className="text-[10px] font-mono text-[var(--text-muted)]">
              {data.childCount} 节点
            </span>
          )}
        </div>
        <div className="text-xs font-semibold text-[var(--text-primary)] truncate">
          {n.title}
        </div>
        <div className="text-[10px] text-[var(--text-muted)] truncate mt-0.5">
          {n.summary}
        </div>
        <Handle
          type="source"
          position={sourcePos}
          className="!w-2 !h-2 !bg-zinc-400 !border-0"
        />
      </div>
    );
  }

  const cm = data.canvasMeta;
  const style = nodeAccent(n.node_type, n.verdict_status, n.is_stale, cm?.kind);
  const isGroup = cm?.kind === "group";
  const isGroupCollapsed = data.isGroupCollapsed ?? cm?.collapsed_default !== false;
  const memberCount = data.groupMemberCount ?? cm?.member_ids?.length ?? 0;
  const hasCodeTabs = Boolean(cm?.cleaned_code || cm?.raw_pseudocode || cm?.raw_asm);
  const dataCount = cm?.extracted_data?.length ?? 0;
  const dualAnchor = [cm?.original_name, cm?.address ? `@ ${cm.address}` : ""]
    .filter(Boolean)
    .join(" ");

  return (
    <div
      className={`w-[280px] rounded-2xl border p-3 shadow-lg transition ${style.border} ${
        selected ? "ring-2 ring-[var(--accent-primary)]" : ""
      }`}
    >
      <Handle
        type="target"
        position={targetPos}
        className="!w-2 !h-2 !bg-zinc-500 !border-0"
      />
      <div className="flex items-center justify-between gap-1.5 mb-1.5">
        <div className="flex items-center gap-1 min-w-0 flex-wrap">
          <span
            className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold ${style.badge}`}
          >
            {isGroup ? `大节点 · ${memberCount} 项` : style.label}
          </span>
          {hasCodeTabs && (
            <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-emerald-500/15 text-emerald-300 inline-flex items-center gap-0.5">
              <Code2 className="w-2.5 h-2.5" /> 代码
            </span>
          )}
          {dataCount > 0 && (
            <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-violet-500/15 text-violet-300 inline-flex items-center gap-0.5">
              <Database className="w-2.5 h-2.5" /> {dataCount}
            </span>
          )}
          {traceCount > 0 && (
            <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-sky-500/15 text-sky-300">
              {traceCount} 步
            </span>
          )}
          {n.revision && n.revision > 1 && (
            <span className="px-1.5 py-0.5 rounded-full text-[10px] font-mono bg-[var(--bg-canvas)] text-[var(--text-secondary)]">
              rev{n.revision}
            </span>
          )}
        </div>
        {isGroup && data.onToggleGroup ? (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              data.onToggleGroup?.(n.id);
            }}
            className="px-2 py-0.5 rounded-full bg-indigo-500/20 hover:bg-indigo-500/35 text-indigo-200 text-[10px] font-medium inline-flex items-center gap-1 shrink-0 transition"
            title={isGroupCollapsed ? "展开大节点内部调用子图" : "收拢大节点"}
          >
            {isGroupCollapsed ? (
              <>
                <FolderOpen className="w-2.5 h-2.5" /> 展开
              </>
            ) : (
              <>
                <FolderClosed className="w-2.5 h-2.5" /> 收拢
              </>
            )}
          </button>
        ) : claim ? (
          <span className="px-1.5 py-0.5 rounded-full bg-sky-500/20 text-sky-200 text-[10px] font-medium flex items-center gap-1 shrink-0">
            <Lock className="w-2.5 h-2.5" /> {claim.member_name}
          </span>
        ) : n.node_type === "capability" ? (
          <Award className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
        ) : n.is_stale ? (
          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
        ) : n.verdict_status === "confirmed" ? (
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
        ) : n.verdict_status === "rejected" ? (
          <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
        ) : null}
      </div>

      <div className="text-xs font-semibold text-[var(--text-primary)] line-clamp-2 leading-snug">
        {cm?.semantic_name ? cm.semantic_name : n.title}
      </div>
      {dualAnchor && (
        <div className="text-[10px] font-mono text-cyan-300/85 truncate mt-0.5">
          {dualAnchor}
        </div>
      )}
      <div className="text-[11px] text-[var(--text-secondary)] line-clamp-2 mt-1 leading-snug">
        {formatConciseSummary(n.summary)}
      </div>

      <Handle
        type="source"
        position={sourcePos}
        className="!w-2 !h-2 !bg-zinc-500 !border-0"
      />
    </div>
  );
});

const nodeTypes = { researchNode: ResearchNodeCard };

interface ResearchGraphViewProps {
  workspacePath: string;
  graph: ResearchGraph | null;
  focusedNodeId?: string | null;
  teamStatus: TeamRoomStatus;
  operatorName: string;
  onRefreshGraph: () => Promise<void>;
  onStatusToast: (msg: string) => void;
}

export const ResearchGraphView: React.FC<ResearchGraphViewProps> = ({
  workspacePath,
  graph,
  focusedNodeId = null,
  teamStatus,
  operatorName,
  onRefreshGraph,
  onStatusToast,
}) => {
  const [nodes, setNodes, onNodesChange] = useNodesState<Node<ResearchNodeData>>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [direction, setDirection] = useState<"DOWN" | "RIGHT">("DOWN");
  const [conciseTree, setConciseTree] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [groupExpandState, setGroupExpandState] = useState<Record<string, boolean>>({});
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    node: GraphNode;
  } | null>(null);

  const handleToggleGroup = useCallback((groupId: string) => {
    setGroupExpandState((prev) => {
      const target = graph?.nodes.find((n) => n.id === groupId);
      const cm = target ? parseCanvasMeta(target) : null;
      const curExpanded =
        prev[groupId] !== undefined ? prev[groupId] : cm?.collapsed_default === false;
      return { ...prev, [groupId]: !curExpanded };
    });
  }, [graph]);

  useEffect(() => {
    if (!focusedNodeId || !graph) return;
    const target = graph.nodes.find((n) => n.id === focusedNodeId);
    if (target) {
      setSelectedNode(target);
      setNodes((prev) =>
        prev.map((rn) => ({
          ...rn,
          selected: rn.id === focusedNodeId,
        })),
      );
    }
  }, [focusedNodeId, graph, setNodes]);

  const rebuildLayout = useCallback(async () => {
    if (!graph) {
      setNodes([]);
      setEdges([]);
      return;
    }
    const res = await layoutResearchGraph(
      graph,
      direction,
      teamStatus.claims,
      !conciseTree,
      groupExpandState,
      handleToggleGroup,
    );
    setNodes(res.nodes);
    setEdges(res.edges);
    if (selectedNode) {
      const refreshed = graph.nodes.find((n) => n.id === selectedNode.id) ?? null;
      setSelectedNode(refreshed);
    }
  }, [
    graph,
    direction,
    conciseTree,
    teamStatus.claims,
    groupExpandState,
    handleToggleGroup,
    setNodes,
    setEdges,
    selectedNode,
  ]);

  useEffect(() => {
    void rebuildLayout();
  }, [graph, direction, conciseTree, teamStatus.claims, groupExpandState]);

  const selectedTraces: NodeExecutionTraceEntry[] = selectedNode
    ? nodes.find((rn) => rn.id === selectedNode.id)?.data.attachedTraces ?? []
    : [];

  const activeClaimForSelected: NodeClaimLock | null = selectedNode
    ? teamStatus.claims.find((c) => c.node_id === selectedNode.id) ?? null
    : null;

  const handleRevise = async (
    node: GraphNode,
    status: "rejected" | "needs_verify",
  ) => {
    setContextMenu(null);
    try {
      const reason =
        status === "rejected"
          ? "人工证伪修订（下游自动标记 STALE）"
          : "标记存疑待复测";
      const res = await reviseNodeVerdict({
        workspace_path: workspacePath,
        run_id: node.run_id,
        node_id: node.id,
        status,
        reason,
        confidence: status === "rejected" ? 0.95 : 0.5,
        evidence_path: node.evidence_path ?? null,
      });
      await onRefreshGraph();
      onStatusToast(
        `已修订节点至 rev${res.updated_node.revision ?? 2}，传播 STALE 至 ${res.stale_node_ids.length} 个下游节点`,
      );
    } catch (e) {
      onStatusToast(`修订失败: ${String(e)}`);
    }
  };

  const handleMarkStale = async (node: GraphNode) => {
    setContextMenu(null);
    try {
      await markNodeStale(workspacePath, node.id, "分析师手动标记为过时节点");
      await onRefreshGraph();
      onStatusToast(`已将节点 ${node.title} 标记为 STALE`);
    } catch (e) {
      onStatusToast(`标记过时失败: ${String(e)}`);
    }
  };

  const handleBranch = async (node: GraphNode) => {
    setContextMenu(null);
    try {
      await branchHypothesisFromNode({
        workspace_path: workspacePath,
        run_id: node.run_id,
        parent_node_id: node.id,
        title: `Branch: ${node.title.slice(0, 26)}`,
        hypothesis: "基于该节点切入验证替代漏洞路径",
        prompt: "Verify alternate exploit branch with deterministic diff",
      });
      await onRefreshGraph();
      onStatusToast("已创建新分支假设与微任务节点");
    } catch (e) {
      onStatusToast(`分叉失败: ${String(e)}`);
    }
  };

  const handleClaimToggle = async (node: GraphNode) => {
    setContextMenu(null);
    const existing = teamStatus.claims.find((c) => c.node_id === node.id);
    try {
      if (existing) {
        await releaseGraphNode(node.id, operatorName);
        onStatusToast(`已释放节点锁: ${node.title}`);
      } else {
        await claimGraphNode(node.id, operatorName);
        onStatusToast(`已锁定跟进节点: ${node.title}`);
      }
      await onRefreshGraph();
    } catch (e) {
      onStatusToast(`锁操作失败: ${String(e)}`);
    }
  };

  const handleDistill = async () => {
    if (!graph) return;
    try {
      const res = await distillRunToBrain(workspacePath, graph.run.id);
      onStatusToast(
        `复盘完成：提取 ${res.cards.length} 条经验卡（跳过无证据 ${res.skipped_without_evidence}）`,
      );
      await onRefreshGraph();
    } catch (e) {
      onStatusToast(`蒸馏失败: ${String(e)}`);
    }
  };

  const handleSendHint = async (node: GraphNode, hintText: string, markStale: boolean) => {
    const clean = hintText.trim();
    if (!clean) return;
    const cm = parseCanvasMeta(node);
    const anchorParts = [
      cm?.semantic_name ? `语义名: ${cm.semantic_name}` : "",
      cm?.original_name ? `原名: ${cm.original_name}` : "",
      cm?.address ? `地址: ${cm.address}` : "",
    ]
      .filter(Boolean)
      .join(" | ");
    const msg = `[人类节点 Hint · ${node.title}${anchorParts ? ` (${anchorParts})` : ""} | node_id=${node.id}]\n${clean}`;
    try {
      await injectRunUserMessage(workspacePath, node.run_id, msg);
      if (markStale) {
        await reviseNodeVerdict({
          workspace_path: workspacePath,
          run_id: node.run_id,
          node_id: node.id,
          status: "needs_verify",
          reason: `人类 Hint: ${clean}`,
          confidence: 0.5,
          evidence_path: node.evidence_path ?? null,
        });
      }
      await onRefreshGraph();
      onStatusToast(
        markStale ? "已向 AI 下达 Hint 并将下游标为 STALE" : "已向当前会话注入节点 Hint",
      );
    } catch (e) {
      onStatusToast(`发送 Hint 失败: ${String(e)}`);
    }
  };

  const groupNodes = (graph?.nodes ?? []).filter((n) => {
    const cm = parseCanvasMeta(n);
    return cm?.kind === "group" && (cm.member_ids?.length ?? 0) > 0;
  });
  const anyGroupExpanded = groupNodes.some((g) => {
    const cm = parseCanvasMeta(g);
    return groupExpandState[g.id] !== undefined
      ? groupExpandState[g.id]
      : cm?.collapsed_default === false;
  });
  const handleToggleAllGroups = () => {
    const nextExpanded = !anyGroupExpanded;
    const next: Record<string, boolean> = {};
    for (const g of groupNodes) {
      next[g.id] = nextExpanded;
    }
    setGroupExpandState(next);
  };

  const staleCount = graph?.nodes.filter((n) => n.is_stale).length ?? 0;

  return (
    <div
      className={
        fullscreen
          ? "fixed inset-3 z-50 rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] shadow-2xl flex flex-col overflow-hidden"
          : "h-full w-full flex flex-col overflow-hidden bg-[var(--bg-canvas)]"
      }
      onClick={() => setContextMenu(null)}
    >
      {/* Top Toolbar */}
      <div className="px-3 py-2 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2 bg-[var(--bg-rail-deep)]/60">
        <div className="flex items-center gap-2 text-xs">
          <span className="font-semibold text-[var(--text-primary)]">
            Gatyusha 科研动机图
          </span>
          <span className="font-mono text-[11px] text-[var(--text-muted)]">
            {graph ? `${graph.nodes.length} 节点 · ${graph.edges.length} 边` : "未选择"}
          </span>
          {staleCount > 0 && (
            <span className="px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-300 text-[10px] font-mono">
              {staleCount} STALE
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {groupNodes.length > 0 && (
            <button
              type="button"
              onClick={handleToggleAllGroups}
              className="px-3 py-1 rounded-full bg-indigo-500/12 border border-indigo-400/35 text-[11px] text-indigo-200 hover:bg-indigo-500/20 inline-flex items-center gap-1"
              title="批量展开或收拢大节点下的局部调用子图"
            >
              {anyGroupExpanded ? (
                <>
                  <FolderClosed className="w-3 h-3" /> 收拢大节点 ({groupNodes.length})
                </>
              ) : (
                <>
                  <FolderOpen className="w-3 h-3" /> 展开大节点 ({groupNodes.length})
                </>
              )}
            </button>
          )}

          <button
            type="button"
            onClick={() => setConciseTree((v) => !v)}
            className={`px-3 py-1 rounded-full border text-[11px] transition ${
              conciseTree
                ? "bg-sky-500/15 border-sky-500/40 text-sky-200"
                : "bg-[var(--bg-card)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
            title="精简树图隐藏琐碎命令行节点并归集至右侧执行轨迹抽屉"
          >
            {conciseTree ? "精简树图" : "含原始命令"}
          </button>

          <button
            type="button"
            onClick={() => setDirection((d) => (d === "DOWN" ? "RIGHT" : "DOWN"))}
            className="px-3 py-1 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            方向: {direction === "DOWN" ? "纵向 TB" : "横向 LR"}
          </button>

          {graph && (
            <button
              type="button"
              onClick={() => void handleDistill()}
              className="px-3 py-1 rounded-full bg-emerald-500/12 border border-emerald-500/30 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
            >
              沉淀至大脑
            </button>
          )}

          <button
            type="button"
            onClick={() => setFullscreen((v) => !v)}
            className="p-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            title={fullscreen ? "退出全屏" : "全屏展开图谱"}
          >
            {fullscreen ? (
              <Minimize2 className="w-3.5 h-3.5" />
            ) : (
              <Maximize2 className="w-3.5 h-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Canvas + Evidence Drawer */}
      <div className="flex-1 flex min-h-0 relative">
        <div className="flex-1 h-full relative">
          {!graph || graph.nodes.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-xs text-[var(--text-muted)] gap-2">
              <GitBranch className="w-6 h-6 opacity-40" />
              <span>当前任务暂无推理节点，发送提示词或运行任务后自动绘制 DAG</span>
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={(_, n) => {
                if (n.data.hubKind) return;
                setSelectedNode(n.data.graphNode);
              }}
              onNodeContextMenu={(e, n) => {
                e.preventDefault();
                if (n.data.hubKind) return;
                setContextMenu({
                  x: e.clientX,
                  y: e.clientY,
                  node: n.data.graphNode,
                });
              }}
              fitView
              fitViewOptions={{ padding: 0.18 }}
              proOptions={{ hideAttribution: true }}
            >
              <Background gap={22} size={1} color="rgba(161,161,161,0.12)" />
              <Controls />
              <MiniMap pannable zoomable />
            </ReactFlow>
          )}
        </div>

        <EvidenceDrawer
          node={selectedNode}
          allNodes={graph?.nodes ?? []}
          attachedTraces={selectedTraces}
          claimLock={activeClaimForSelected}
          teamActive={teamStatus.active}
          groupExpandState={groupExpandState}
          onToggleGroup={handleToggleGroup}
          onSelectNode={(n) => setSelectedNode(n)}
          onClose={() => setSelectedNode(null)}
          onBranchClick={(n) => void handleBranch(n)}
          onReviseClick={(n) => void handleRevise(n, "rejected")}
          onSendHint={(n, text, markStale) => void handleSendHint(n, text, markStale)}
        />
      </div>

      {/* Right-click Context Menu */}
      {contextMenu && (
        <div
          style={{ left: contextMenu.x, top: contextMenu.y }}
          className="fixed z-50 w-56 rounded-2xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl p-1.5 space-y-0.5 text-xs"
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            onClick={() => void handleRevise(contextMenu.node, "rejected")}
            className="w-full flex items-center gap-2 px-3 py-1.5 rounded-full text-rose-300 hover:bg-[var(--bg-card)] text-left"
          >
            <XCircle className="w-3.5 h-3.5" /> 标记证伪并传播 STALE
          </button>
          <button
            type="button"
            onClick={() => void handleRevise(contextMenu.node, "needs_verify")}
            className="w-full flex items-center gap-2 px-3 py-1.5 rounded-full text-amber-300 hover:bg-[var(--bg-card)] text-left"
          >
            <RefreshCw className="w-3.5 h-3.5" /> 标记存疑 (NeedsVerify)
          </button>
          <button
            type="button"
            onClick={() => void handleMarkStale(contextMenu.node)}
            className="w-full flex items-center gap-2 px-3 py-1.5 rounded-full text-[var(--text-primary)] hover:bg-[var(--bg-card)] text-left"
          >
            <ShieldAlert className="w-3.5 h-3.5 text-amber-400" /> 标为逻辑过时
          </button>
          <button
            type="button"
            onClick={() => void handleBranch(contextMenu.node)}
            className="w-full flex items-center gap-2 px-3 py-1.5 rounded-full text-sky-300 hover:bg-[var(--bg-card)] text-left"
          >
            <GitBranch className="w-3.5 h-3.5" /> 从此处重开分支
          </button>
          {teamStatus.active && (
            <button
              type="button"
              onClick={() => void handleClaimToggle(contextMenu.node)}
              className="w-full flex items-center gap-2 px-3 py-1.5 rounded-full text-emerald-300 hover:bg-[var(--bg-card)] text-left border-t border-[var(--border-subtle)] mt-1 pt-1.5"
            >
              {teamStatus.claims.some((c) => c.node_id === contextMenu.node.id) ? (
                <>
                  <Unlock className="w-3.5 h-3.5" /> 释放靶点锁
                </>
              ) : (
                <>
                  <Lock className="w-3.5 h-3.5" /> 领取靶点锁
                </>
              )}
            </button>
          )}
        </div>
      )}
    </div>
  );
};
