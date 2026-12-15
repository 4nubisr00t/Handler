import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Database,
  Download,
  FileText,
  FolderClosed,
  FolderOpen,
  Lock,
  MessageSquarePlus,
  RefreshCw,
  Scale,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import { fetchTeamArtifact, readEvidenceFile } from "../api/bridge";
import type {
  EvidencePreviewDto,
  GraphNode,
  NodeClaimLock,
  NodeExecutionTraceEntry,
} from "../types/handler";
import { parseCanvasMeta } from "../utils/elkLayout";

interface EvidenceDrawerProps {
  node: GraphNode | null;
  allNodes?: GraphNode[];
  attachedTraces?: NodeExecutionTraceEntry[];
  claimLock?: NodeClaimLock | null;
  teamActive?: boolean;
  groupExpandState?: Record<string, boolean>;
  onToggleGroup?: (groupId: string) => void;
  onSelectNode?: (node: GraphNode) => void;
  onClose: () => void;
  onBranchClick: (node: GraphNode) => void;
  onReviseClick: (node: GraphNode) => void;
  onSendHint?: (node: GraphNode, hintText: string, markStale: boolean) => void | Promise<void>;
}

type CodeTabKey = "cleaned" | "raw" | "asm";

export const EvidenceDrawer: React.FC<EvidenceDrawerProps> = ({
  node,
  allNodes = [],
  attachedTraces = [],
  claimLock,
  teamActive = false,
  groupExpandState,
  onToggleGroup,
  onSelectNode,
  onClose,
  onBranchClick,
  onReviseClick,
  onSendHint,
}) => {
  const [preview, setPreview] = useState<EvidencePreviewDto | null>(null);
  const [remoteContent, setRemoteContent] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [expandedTraceIdx, setExpandedTraceIdx] = useState<number | null>(null);
  const [codeTab, setCodeTab] = useState<CodeTabKey>("cleaned");
  const [hintDraft, setHintDraft] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const canvasMeta = useMemo(
    () => (node ? parseCanvasMeta(node) : null),
    [node],
  );

  const codeTabs = useMemo(() => {
    const list: Array<{ key: CodeTabKey; label: string; code: string }> = [];
    if (canvasMeta?.cleaned_code) {
      list.push({ key: "cleaned", label: "整理代码", code: canvasMeta.cleaned_code });
    }
    if (canvasMeta?.raw_pseudocode) {
      list.push({ key: "raw", label: "原始伪代码", code: canvasMeta.raw_pseudocode });
    }
    if (canvasMeta?.raw_asm) {
      list.push({ key: "asm", label: "原始汇编", code: canvasMeta.raw_asm });
    }
    return list;
  }, [canvasMeta]);

  useEffect(() => {
    if (codeTabs.length > 0 && !codeTabs.some((t) => t.key === codeTab)) {
      setCodeTab(codeTabs[0].key);
    }
  }, [node?.id, codeTabs, codeTab]);

  const handleCopy = (key: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1400);
  };

  const mergedTraces = useMemo(() => {
    const out: NodeExecutionTraceEntry[] = [...attachedTraces];
    if (out.length === 0 && node?.metadata_json) {
      try {
        const parsed = JSON.parse(node.metadata_json) as {
          execution_trace?: NodeExecutionTraceEntry[];
        };
        if (Array.isArray(parsed?.execution_trace)) {
          out.push(...parsed.execution_trace);
        }
      } catch {
        // ignore invalid metadata_json
      }
    }
    return out;
  }, [attachedTraces, node]);

  useEffect(() => {
    setRemoteContent(null);
    if (!node?.evidence_path) {
      setPreview(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    readEvidenceFile(node.evidence_path)
      .then((res) => {
        if (!cancelled) setPreview(res);
      })
      .catch(() => {
        if (!cancelled) setPreview(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [node]);

  if (!node) return null;

  const status = node.verdict_status;
  const confPct =
    node.confidence != null ? Math.round(node.confidence * 100) : null;

  const handleTeamPull = async () => {
    if (!node.evidence_path) return;
    try {
      const data = await fetchTeamArtifact(node.evidence_path);
      setRemoteContent(data);
    } catch (e) {
      setRemoteContent(`拉取团队产物失败: ${String(e)}`);
    }
  };

  const activeCodeTab = codeTabs.find((t) => t.key === codeTab) ?? codeTabs[0] ?? null;
  const groupMemberNodes = useMemo(() => {
    if (canvasMeta?.kind !== "group" || !canvasMeta.member_ids?.length) return [];
    const byId = new Map(allNodes.map((n) => [n.id, n]));
    return canvasMeta.member_ids
      .map((id) => byId.get(id))
      .filter((n): n is GraphNode => Boolean(n));
  }, [canvasMeta, allNodes]);
  const isGroupExpanded =
    node && canvasMeta?.kind === "group"
      ? (groupExpandState?.[node.id] ?? canvasMeta.collapsed_default === false)
      : false;

  return (
    <aside className="w-[420px] shrink-0 h-full bg-[var(--bg-canvas)] border-l border-[var(--border-subtle)] flex flex-col overflow-hidden z-20">
      <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex items-center justify-between">
        <div className="flex items-center gap-2 min-w-0">
          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono uppercase bg-[var(--bg-card)] text-sky-300">
            {node.node_type}
          </span>
          {node.revision && node.revision > 1 && (
            <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-card)] text-[var(--text-secondary)]">
              rev{node.revision}
            </span>
          )}
          <span className="text-xs font-semibold text-[var(--text-primary)] truncate">
            证据与修订检查
          </span>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1 rounded hover:bg-[var(--bg-card)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-3.5">
        {node.is_stale && (
          <div className="p-2.5 rounded-xl bg-amber-500/12 border border-amber-500/35 text-xs text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
            <div>
              <div className="font-semibold">下游逻辑已过时 [STALE]</div>
              <div className="text-[11px] opacity-90 mt-0.5">
                {node.stale_reason || "上游假设或结论已被修正，请复检或重开分支。"}
              </div>
            </div>
          </div>
        )}

        {claimLock && (
          <div className="p-2.5 rounded-xl bg-sky-500/12 border border-sky-500/35 text-xs text-sky-200 flex items-center gap-2">
            <Lock className="w-3.5 h-3.5 shrink-0 text-sky-400" />
            <span>
              当前由 <strong>{claimLock.member_name}</strong> 锁定跟进
            </span>
          </div>
        )}

        <div>
          <div className="text-sm font-semibold text-[var(--text-primary)]">
            {canvasMeta?.semantic_name ? canvasMeta.semantic_name : node.title}
          </div>
          {canvasMeta?.semantic_name && canvasMeta.semantic_name !== node.title && (
            <div className="text-[11px] text-[var(--text-muted)] mt-0.5">
              {node.title}
            </div>
          )}
          <p className="text-xs text-[var(--text-secondary)] mt-1.5 leading-relaxed">
            {node.summary}
          </p>
          <div className="text-[10px] font-mono text-[var(--text-muted)] mt-2">
            ID: {node.id}
          </div>
        </div>

        {/* Dual-Name Symbol Anchor Card */}
        {(canvasMeta?.original_name || canvasMeta?.semantic_name || canvasMeta?.address) && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-cyan-500/30 space-y-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-semibold text-cyan-300">符号与地址锚点</span>
              <button
                type="button"
                onClick={() =>
                  handleCopy(
                    "anchor",
                    [canvasMeta?.semantic_name, canvasMeta?.original_name, canvasMeta?.address]
                      .filter(Boolean)
                      .join(" "),
                  )
                }
                className="inline-flex items-center gap-1 text-[10px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                {copiedKey === "anchor" ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                复制
              </button>
            </div>
            <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono">
              {canvasMeta.semantic_name && (
                <div className="p-1.5 rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                  <div className="text-[10px] text-[var(--text-muted)]">语义新名</div>
                  <div className="text-emerald-300 truncate">{canvasMeta.semantic_name}</div>
                </div>
              )}
              {canvasMeta.original_name && (
                <div className="p-1.5 rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                  <div className="text-[10px] text-[var(--text-muted)]">原始名称</div>
                  <div className="text-[var(--text-primary)] truncate">{canvasMeta.original_name}</div>
                </div>
              )}
              {canvasMeta.address && (
                <div className="col-span-2 p-1.5 rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)] flex items-center justify-between">
                  <span className="text-[10px] text-[var(--text-muted)]">地址锚点</span>
                  <span className="text-cyan-300">{canvasMeta.address}</span>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Dual-Track Code Viewer */}
        {activeCodeTab && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[var(--text-primary)] inline-flex items-center gap-1.5">
                <Code2 className="w-3.5 h-3.5 text-emerald-400" />
                双轨代码对照
              </span>
              <button
                type="button"
                onClick={() => handleCopy(`code_${activeCodeTab.key}`, activeCodeTab.code)}
                className="inline-flex items-center gap-1 text-[10px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                {copiedKey === `code_${activeCodeTab.key}` ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                复制代码
              </button>
            </div>
            <div className="flex items-center gap-1 flex-wrap">
              {codeTabs.map((t) => (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setCodeTab(t.key)}
                  className={`px-2.5 py-1 rounded-full text-[11px] font-medium transition ${
                    t.key === activeCodeTab.key
                      ? "bg-emerald-500/20 border border-emerald-500/45 text-emerald-200"
                      : "bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
            <pre className="p-2.5 rounded-lg bg-[var(--bg-rail-deep)] border border-[var(--border-subtle)] text-[11px] font-mono text-[var(--text-secondary)] overflow-x-auto max-h-64 whitespace-pre">
              {activeCodeTab.code}
            </pre>
          </div>
        )}

        {/* Extracted Data Cards */}
        {canvasMeta?.extracted_data && canvasMeta.extracted_data.length > 0 && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-violet-500/30 space-y-2">
            <div className="text-xs font-semibold text-violet-300 inline-flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5" />
              提取数据 ({canvasMeta.extracted_data.length})
            </div>
            <div className="space-y-1.5 max-h-48 overflow-y-auto pr-0.5">
              {canvasMeta.extracted_data.map((item, idx) => (
                <div
                  key={`${item.label}_${idx}`}
                  className="p-2 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] space-y-1 text-[11px] font-mono"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-violet-200 font-semibold truncate">{item.label}</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(`data_${idx}`, item.value)}
                      className="text-[10px] text-[var(--text-muted)] hover:text-[var(--text-primary)] shrink-0"
                    >
                      {copiedKey === `data_${idx}` ? "已复制" : "复制"}
                    </button>
                  </div>
                  <div className="text-[var(--text-primary)] break-all">{item.value}</div>
                  {item.note && (
                    <div className="text-[10px] font-sans text-[var(--text-muted)]">{item.note}</div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Macro Group Members */}
        {canvasMeta?.kind === "group" && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-indigo-500/35 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-indigo-200">
                大节点成员 ({groupMemberNodes.length})
              </span>
              {onToggleGroup && (
                <button
                  type="button"
                  onClick={() => onToggleGroup(node.id)}
                  className="px-2.5 py-0.5 rounded-full bg-indigo-500/20 hover:bg-indigo-500/35 text-indigo-200 text-[10px] inline-flex items-center gap-1"
                >
                  {isGroupExpanded ? (
                    <>
                      <FolderClosed className="w-3 h-3" /> 收拢子图
                    </>
                  ) : (
                    <>
                      <FolderOpen className="w-3 h-3" /> 展开子图
                    </>
                  )}
                </button>
              )}
            </div>
            {groupMemberNodes.length > 0 ? (
              <div className="space-y-1 max-h-40 overflow-y-auto">
                {groupMemberNodes.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => onSelectNode?.(m)}
                    className="w-full text-left px-2.5 py-1.5 rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-indigo-400/50 transition"
                  >
                    <div className="text-[11px] font-medium text-[var(--text-primary)] truncate">
                      {parseCanvasMeta(m)?.semantic_name || m.title}
                    </div>
                    <div className="text-[10px] text-[var(--text-muted)] truncate">
                      {m.summary}
                    </div>
                  </button>
                ))}
              </div>
            ) : (
              <div className="text-[11px] text-[var(--text-muted)]">暂无关联子节点</div>
            )}
          </div>
        )}

        {/* Verdict */}
        <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-[var(--text-secondary)] flex items-center gap-1.5">
              <Scale className="w-3.5 h-3.5 text-emerald-400" />
              JEV 裁决
            </span>
            {status === "confirmed" ? (
              <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 font-mono text-[11px] flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3" /> CONFIRMED
              </span>
            ) : status === "needs_verify" ? (
              <span className="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 font-mono text-[11px] flex items-center gap-1">
                <AlertTriangle className="w-3 h-3" /> NEEDS_VERIFY
              </span>
            ) : status === "rejected" ? (
              <span className="px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300 font-mono text-[11px] flex items-center gap-1">
                <XCircle className="w-3 h-3" /> REJECTED
              </span>
            ) : (
              <span className="text-[11px] font-mono text-[var(--text-muted)]">
                过程节点
              </span>
            )}
          </div>
          {confPct !== null && (
            <div className="flex justify-between text-[11px] font-mono text-[var(--text-secondary)]">
              <span>置信度</span>
              <span>{confPct}%</span>
            </div>
          )}
        </div>

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => onBranchClick(node)}
            className="py-1.5 px-3 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-primary)] text-xs font-medium hover:border-[var(--border-strong)] transition"
          >
            分叉新假设
          </button>
          <button
            type="button"
            onClick={() => onReviseClick(node)}
            className="py-1.5 px-3 rounded-full bg-amber-500/12 border border-amber-500/35 text-amber-200 text-xs font-medium hover:bg-amber-500/20 flex items-center justify-center gap-1 transition"
          >
            <RefreshCw className="w-3 h-3" /> 修订/传 Stale
          </button>
        </div>

        {/* Direct Human Hint Form */}
        {onSendHint && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-sky-500/30 space-y-2">
            <div className="text-xs font-semibold text-sky-300 inline-flex items-center gap-1.5">
              <MessageSquarePlus className="w-3.5 h-3.5" />
              针对此节点给 AI 下 Hint
            </div>
            <textarea
              value={hintDraft}
              onChange={(e) => setHintDraft(e.target.value)}
              rows={2}
              placeholder="例如：这不是标准 TEA，注意 0x401844 的魔改 Delta 常数，重写解密逻辑"
              className="w-full rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] px-2.5 py-1.5 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none focus:border-sky-400/60 resize-y"
            />
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={!hintDraft.trim()}
                onClick={() => {
                  const txt = hintDraft.trim();
                  if (!txt) return;
                  void onSendHint(node, txt, false);
                  setHintDraft("");
                }}
                className="py-1.5 px-2.5 rounded-full bg-sky-500/15 border border-sky-500/40 text-sky-200 text-[11px] font-medium hover:bg-sky-500/25 disabled:opacity-40 transition"
              >
                发送 Hint
              </button>
              <button
                type="button"
                disabled={!hintDraft.trim()}
                onClick={() => {
                  const txt = hintDraft.trim();
                  if (!txt) return;
                  void onSendHint(node, txt, true);
                  setHintDraft("");
                }}
                className="py-1.5 px-2.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-200 text-[11px] font-medium hover:bg-amber-500/25 disabled:opacity-40 transition"
              >
                Hint 并标 STALE
              </button>
            </div>
          </div>
        )}

        {/* HTTP Diff */}
        {preview?.http_diff && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-emerald-500/30 space-y-2">
            <div className="text-xs font-semibold text-emerald-300">
              HTTP 三门控 Diff 对比
            </div>
            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
              <div className="p-2 rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                <div className="text-[var(--text-muted)]">Baseline</div>
                <div className="text-[var(--text-primary)]">
                  HTTP {preview.http_diff.baseline.status_code} ·{" "}
                  {preview.http_diff.baseline.body_len}B
                </div>
              </div>
              <div className="p-2 rounded bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                <div className="text-[var(--text-muted)]">Attack</div>
                <div className="text-emerald-300">
                  HTTP {preview.http_diff.attack.status_code} ·{" "}
                  {preview.http_diff.attack.body_len}B
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Execution Trace Drawer (collapsed commands & outputs) */}
        {mergedTraces.length > 0 && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-[var(--text-primary)] inline-flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-sky-400" />
                执行轨迹抽屉 ({mergedTraces.length})
              </span>
              <span className="text-[10px] font-mono text-[var(--text-muted)]">
                下沉明细
              </span>
            </div>
            <div className="space-y-1.5 max-h-64 overflow-y-auto pr-0.5">
              {mergedTraces.map((tr, idx) => {
                const isOpen = expandedTraceIdx === idx;
                return (
                  <div
                    key={tr.id ?? `${idx}`}
                    className="rounded-lg bg-[var(--bg-canvas)] border border-[var(--border-subtle)] overflow-hidden"
                  >
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedTraceIdx(isOpen ? null : idx)
                      }
                      className="w-full px-2.5 py-1.5 flex items-center justify-between gap-2 text-left text-[11px] hover:bg-[var(--bg-card-hover)] transition"
                    >
                      <span className="min-w-0 flex-1 truncate font-mono text-[var(--text-primary)]">
                        {tr.title || tr.command || tr.detail || `Step ${idx + 1}`}
                      </span>
                      <span className="flex items-center gap-1 shrink-0 text-[10px] font-mono text-[var(--text-muted)]">
                        {tr.exit_code !== null && tr.exit_code !== undefined && (
                          <span
                            className={
                              tr.exit_code === 0
                                ? "text-emerald-400"
                                : "text-rose-400"
                            }
                          >
                            #{tr.exit_code}
                          </span>
                        )}
                        {isOpen ? (
                          <ChevronDown className="w-3 h-3" />
                        ) : (
                          <ChevronRight className="w-3 h-3" />
                        )}
                      </span>
                    </button>
                    {isOpen && (
                      <div className="px-2.5 pb-2 pt-1 border-t border-[var(--border-subtle)] space-y-1 text-[10px] font-mono text-[var(--text-secondary)]">
                        {tr.command && (
                          <div className="break-all text-sky-300">
                            $ {tr.command}
                          </div>
                        )}
                        {tr.detail && (
                          <div className="break-words text-[var(--text-muted)]">
                            {tr.detail}
                          </div>
                        )}
                        {tr.output_preview && (
                          <pre className="p-1.5 rounded bg-[var(--bg-rail-deep)] max-h-32 overflow-y-auto whitespace-pre-wrap break-all">
                            {tr.output_preview}
                          </pre>
                        )}
                        {tr.evidence_path && (
                          <div className="truncate text-emerald-300">
                            {tr.evidence_path}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Artifact File Content */}
        {node.evidence_path && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
              <span className="flex items-center gap-1 font-mono truncate">
                <FileText className="w-3.5 h-3.5 shrink-0" />
                {node.evidence_path}
              </span>
              {teamActive && (
                <button
                  type="button"
                  onClick={() => void handleTeamPull()}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[10px] hover:text-[var(--text-primary)] shrink-0"
                >
                  <Download className="w-3 h-3" /> 拉取产物
                </button>
              )}
            </div>
            <pre className="p-2.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[11px] font-mono text-[var(--text-secondary)] overflow-x-auto max-h-60 whitespace-pre-wrap break-all">
              {loading
                ? "读取磁盘证据中..."
                : remoteContent ?? preview?.content ?? "(暂无磁盘证据内容)"}
            </pre>
          </div>
        )}
      </div>
    </aside>
  );
};
