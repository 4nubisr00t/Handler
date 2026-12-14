import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  Download,
  Globe2,
  Link2,
  Loader2,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Star,
  Wand2,
  WifiOff,
} from "lucide-react";
import {
  skillsInstall,
  skillsList,
  skillsShInstall,
  skillsShSearch,
} from "../../api/bridge";
import type {
  SkillLibraryState,
  SkillListItemDto,
  SkillListResponseDto,
  SkillsShCandidateDto,
} from "../../types/handler";
import { HandlerLogo } from "../../components/BrandIcons";
import { CapsuleSelect } from "../../components/CapsuleSelect";
import {
  PTES_STAGE_OPTIONS,
  SKILL_CATEGORIES,
  SKILL_CATEGORY_ICON_MAP,
  SKILL_ENV_OPTIONS,
} from "./constants";
import { SkillDetailModal } from "./SkillDetailModal";

interface SkillsCenterPanelProps {
  workspacePath: string;
  selectedRunId: string | null;
  libState: SkillLibraryState;
  stagedOptCount: number;
  onToggleRouter: () => void;
  onOpenOptModal: () => void;
  onOpenAddSkillModal: () => void;
  onTriggerOpt: (slug: string) => void;
  onInsertPrompt: (text: string) => void;
  onStatusToast: (msg: string) => void;
}

type QuickViewScope = "all" | "featured" | "installed" | "skills_sh";

const SkillAuthorAvatar: React.FC<{
  author: string;
  source: string;
  avatar?: string | null;
}> = ({ author, source, avatar }) => {
  const [imgErr, setImgErr] = useState(false);
  if (source === "builtin" || author === "Handler Official") {
    return <HandlerLogo size={16} className="rounded-full" />;
  }
  if (avatar && !imgErr) {
    return (
      <img
        src={avatar}
        alt={author}
        width={16}
        height={16}
        onError={() => setImgErr(true)}
        className="w-4 h-4 rounded-full object-cover border border-white/10 shrink-0"
      />
    );
  }
  const initial = (author.trim()[0] || "S").toUpperCase();
  return (
    <span className="w-4 h-4 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[9px] font-semibold text-[var(--text-secondary)] inline-flex items-center justify-center shrink-0">
      {initial}
    </span>
  );
};

export const SkillsCenterPanel: React.FC<SkillsCenterPanelProps> = ({
  libState,
  stagedOptCount,
  onToggleRouter,
  onOpenOptModal,
  onOpenAddSkillModal,
  onTriggerOpt,
  onInsertPrompt,
  onStatusToast,
}) => {
  const [scope, setScope] = useState<QuickViewScope>("all");
  const [category, setCategory] = useState<string>("all");
  const [stage, setStage] = useState<string>("all");
  const [envFilter, setEnvFilter] = useState<string>("all");
  const [offlineOnly, setOfflineOnly] = useState<boolean>(false);
  const [query, setQuery] = useState<string>("");
  const [data, setData] = useState<SkillListResponseDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [detailSlug, setDetailSlug] = useState<string | null>(null);
  const [installingSlug, setInstallingSlug] = useState<string | null>(null);

  // skills.sh live discovery state
  const [shQuery, setShQuery] = useState<string>("security");
  const [shResults, setShResults] = useState<SkillsShCandidateDto[]>([]);
  const [shLoading, setShLoading] = useState<boolean>(false);
  const [shError, setShError] = useState<string | null>(null);
  const [shInstallingId, setShInstallingId] = useState<string | null>(null);

  // Fetch full unfiltered catalog once (and on explicit mutations) so switching sidebar
  // categories / filters / search executes instantaneously (<1ms) in client-side useMemo.
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const res = await skillsList({
        query: null,
        category: null,
        stage: null,
        envFilter: null,
        installedOnly: false,
        featuredOnly: false,
        offlineOnly: false,
      });
      setData(res);
    } catch (err) {
      onStatusToast(`加载技能列表失败: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [onStatusToast]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const filteredItems = useMemo(() => {
    const all = data?.items ?? [];
    const q = query.trim().toLowerCase();
    return all.filter((item) => {
      if (scope === "installed" && !item.installed) return false;
      if (scope === "featured" && !item.featured) return false;
      if (category !== "all" && item.category !== category) return false;
      if (stage !== "all" && !(item.stages ?? []).some((s) => s.toLowerCase() === stage.toLowerCase())) {
        return false;
      }
      if (envFilter !== "all" && !(item.os_support ?? []).some((o) => o.toLowerCase() === envFilter.toLowerCase())) {
        return false;
      }
      if (offlineOnly && !item.offline_ready) return false;
      if (q) {
        const hay = `${item.slug} ${item.title} ${item.summary} ${item.author} ${item.category} ${(item.triggers ?? []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [data, scope, category, stage, envFilter, offlineOnly, query]);

  const runSkillsShSearch = useCallback(
    async (kw: string) => {
      const trimmed = kw.trim();
      if (!trimmed) {
        setShResults([]);
        return;
      }
      setShLoading(true);
      setShError(null);
      try {
        const res = await skillsShSearch(trimmed);
        setShResults(res);
      } catch (err) {
        setShError(String(err));
      } finally {
        setShLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    if (scope === "skills_sh" && shResults.length === 0 && !shLoading && !shError) {
      void runSkillsShSearch(shQuery);
    }
  }, [scope, shQuery, shResults.length, shLoading, shError, runSkillsShSearch]);

  const domainCategories = SKILL_CATEGORIES.filter((c) => c.group === "domain");
  const scenarioCategories = SKILL_CATEGORIES.filter((c) => c.group === "scenario");

  const handleInstallBuiltin = async (
    e: React.MouseEvent,
    item: SkillListItemDto,
  ) => {
    e.stopPropagation();
    if (item.installed) {
      setDetailSlug(item.slug);
      return;
    }
    setInstallingSlug(item.slug);
    try {
      await skillsInstall(item.slug);
      await reload();
      onStatusToast(`已安装完整技能包 /${item.slug}（含 scripts/references/examples）`);
    } catch (err) {
      onStatusToast(`安装失败: ${String(err)}`);
    } finally {
      setInstallingSlug(null);
    }
  };

  const handleInstallFromSkillsSh = async (cand: SkillsShCandidateDto) => {
    setShInstallingId(cand.id);
    try {
      const detail = await skillsShInstall(cand.source, cand.skill_id, cand.name);
      await reload();
      setShResults((prev) =>
        prev.map((c) => (c.id === cand.id ? { ...c, installed: true } : c)),
      );
      const auditTag =
        detail.item.audit_status === "fail"
          ? "（安全体检发现高危项，已默认停用，请先查看详情）"
          : detail.item.audit_status === "warn"
            ? "（安全体检存在警告提示）"
            : "（安全体检通过）";
      onStatusToast(`已安装 skills.sh 技能 /${detail.item.slug} ${auditTag}`);
      setDetailSlug(detail.item.slug);
    } catch (err) {
      onStatusToast(`skills.sh 安装失败: ${String(err)}`);
    } finally {
      setShInstallingId(null);
    }
  };

  return (
    <div className="flex flex-col md:flex-row gap-5 items-start">
      {/* Left Navigation Sidebar */}
      <aside className="w-full md:w-[228px] shrink-0 space-y-4 text-xs">
        {/* Top Quick Tabs */}
        <div className="space-y-1">
          <button
            type="button"
            onClick={() => {
              setScope("all");
              setCategory("all");
            }}
            className={`w-full flex items-center justify-between px-3.5 py-2 rounded-full transition ${
              scope === "all" && category === "all"
                ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
            }`}
          >
            <span className="inline-flex items-center gap-2.5">
              <Sparkles className="w-4 h-4 shrink-0" />
              <span>全部技能</span>
            </span>
            <span className="text-[11px] font-mono text-[var(--text-muted)]">
              {data?.total_unique ?? 0}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setScope("featured");
              setCategory("all");
            }}
            className={`w-full flex items-center justify-between px-3.5 py-2 rounded-full transition ${
              scope === "featured" && category === "all"
                ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
            }`}
          >
            <span className="inline-flex items-center gap-2.5">
              <Star className="w-4 h-4 shrink-0" />
              <span>Handler 精选</span>
            </span>
            <span className="text-[11px] font-mono text-[var(--text-muted)]">
              {data?.featured_count ?? 0}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setScope("installed");
              setCategory("all");
            }}
            className={`w-full flex items-center justify-between px-3.5 py-2 rounded-full transition ${
              scope === "installed" && category === "all"
                ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
            }`}
          >
            <span className="inline-flex items-center gap-2.5">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>已安装</span>
            </span>
            <span className="text-[11px] font-mono text-[var(--text-muted)]">
              {data?.installed_count ?? 0}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setScope("skills_sh");
              setCategory("all");
            }}
            className={`w-full flex items-center justify-between px-3.5 py-2 rounded-full transition ${
              scope === "skills_sh"
                ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-strong)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
            }`}
          >
            <span className="inline-flex items-center gap-2.5">
              <Globe2 className="w-4 h-4 shrink-0 text-sky-400" />
              <span>skills.sh 商店</span>
            </span>
            <span className="px-1.5 py-0.5 rounded-full bg-sky-500/15 text-[10px] font-mono text-sky-300">
              在线
            </span>
          </button>
        </div>

        {/* Group 1: 安全技术领域 */}
        <div className="space-y-1">
          <div className="px-3 pb-1 text-[11px] font-medium text-[var(--text-muted)]">
            安全技术领域
          </div>
          {domainCategories.map((cat) => {
            const active = scope !== "skills_sh" && category === cat.id;
            const count = data?.category_counts[cat.id] ?? 0;
            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => {
                  setScope("all");
                  setCategory(cat.id);
                }}
                className={`w-full flex items-center justify-between px-3.5 py-1.5 rounded-full transition ${
                  active
                    ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                }`}
              >
                <span className="inline-flex items-center gap-2.5 min-w-0 truncate">
                  <span
                    className={
                      active
                        ? "text-[var(--text-primary)]"
                        : "text-[var(--text-muted)]"
                    }
                  >
                    {cat.icon}
                  </span>
                  <span className="truncate">{cat.label}</span>
                </span>
                <span className="text-[11px] font-mono text-[var(--text-muted)] shrink-0">
                  {count}
                </span>
              </button>
            );
          })}
        </div>

        {/* Group 2: 实战场景与通用 */}
        <div className="space-y-1">
          <div className="px-3 pb-1 text-[11px] font-medium text-[var(--text-muted)]">
            实战场景与通用
          </div>
          {scenarioCategories.map((cat) => {
            const active = scope !== "skills_sh" && category === cat.id;
            const count = data?.category_counts[cat.id] ?? 0;
            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => {
                  setScope("all");
                  setCategory(cat.id);
                }}
                className={`w-full flex items-center justify-between px-3.5 py-1.5 rounded-full transition ${
                  active
                    ? "bg-[var(--bg-card)] text-[var(--text-primary)] font-medium border border-[var(--border-subtle)]"
                    : "text-[var(--text-secondary)] hover:bg-[var(--bg-card)]/60 hover:text-[var(--text-primary)]"
                }`}
              >
                <span className="inline-flex items-center gap-2.5 min-w-0 truncate">
                  <span
                    className={
                      active
                        ? "text-[var(--text-primary)]"
                        : "text-[var(--text-muted)]"
                    }
                  >
                    {cat.icon}
                  </span>
                  <span className="truncate">{cat.label}</span>
                </span>
                <span className="text-[11px] font-mono text-[var(--text-muted)] shrink-0">
                  {count}
                </span>
              </button>
            );
          })}
        </div>
      </aside>

      {/* Right Main Area */}
      {scope === "skills_sh" ? (
        <div className="flex-1 min-w-0 space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runSkillsShSearch(shQuery);
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <div className="flex-1 min-w-[240px] relative">
              <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                value={shQuery}
                onChange={(e) => setShQuery(e.target.value)}
                placeholder="实时检索 skills.sh（例如 security、pentest、mcp、react、python）..."
                className="w-full pl-9 pr-4 py-2 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] outline-none focus:border-[var(--border-strong)] transition"
              />
            </div>
            <button
              type="submit"
              disabled={shLoading}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-xs font-medium hover:opacity-90 disabled:opacity-50 transition"
            >
              {shLoading ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Globe2 className="w-3.5 h-3.5" />
              )}
              <span>搜索 skills.sh</span>
            </button>
          </form>

          <div className="text-[11px] text-[var(--text-muted)] flex items-center justify-between gap-2 px-1">
            <span>
              直连 GitHub 拉取完整技能目录（含 `SKILL.md` / `scripts/` / `references/`），零 Node.js 22+ 依赖，落盘后自动执行静态安全体检。
            </span>
            <span className="font-mono shrink-0">{shResults.length} 条结果</span>
          </div>

          {shError && (
            <div className="p-4 rounded-2xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-200">
              skills.sh 检索失败：{shError}
            </div>
          )}

          {shLoading ? (
            <div className="py-16 flex items-center justify-center gap-2 text-xs text-[var(--text-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>正在检索 skills.sh 社区技能库...</span>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {shResults.map((cand) => {
                const busy = shInstallingId === cand.id;
                return (
                  <div
                    key={cand.id}
                    className="rounded-2xl bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] p-4 flex flex-col justify-between gap-3 transition min-h-[164px]"
                  >
                    <div className="space-y-2">
                      <div className="flex items-start gap-2.5">
                        <span className="mt-0.5 text-sky-400 shrink-0">
                          <Globe2 className="w-4 h-4" />
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                            {cand.name}
                          </div>
                          <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                            {cand.source} · {cand.skill_id}
                          </div>
                        </div>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)] line-clamp-3 leading-relaxed">
                        {cand.description}
                      </p>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-1 border-t border-[var(--border-subtle)]/50">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <SkillAuthorAvatar
                          author={cand.source.split("/")[0] || "skills.sh"}
                          source="skills_sh"
                          avatar={cand.author_avatar}
                        />
                        <span className="text-[11px] text-[var(--text-muted)] truncate">
                          {cand.source.split("/")[0] || "skills.sh"}
                        </span>
                        {cand.installs > 0 && (
                          <span className="text-[10px] font-mono text-[var(--text-muted)] shrink-0">
                            · {cand.installs}
                          </span>
                        )}
                      </div>

                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleInstallFromSkillsSh(cand)}
                        className={`inline-flex items-center gap-1 px-3 py-1 rounded-full text-[11px] font-medium border transition shrink-0 ${
                          cand.installed
                            ? "bg-emerald-500/12 border-emerald-500/30 text-emerald-300"
                            : "bg-[var(--bg-popover)] hover:bg-[var(--accent-primary)] hover:text-[var(--accent-fg)] border-[var(--border-strong)] text-[var(--text-primary)]"
                        }`}
                      >
                        {busy ? (
                          <>
                            <Loader2 className="w-3 h-3 animate-spin" />
                            <span>下载体检中</span>
                          </>
                        ) : cand.installed ? (
                          <>
                            <Check className="w-3 h-3" />
                            <span>已安装</span>
                          </>
                        ) : (
                          <>
                            <Download className="w-3 h-3" />
                            <span>安装</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {!shLoading && !shError && shResults.length === 0 && (
            <div className="py-16 text-center rounded-2xl border border-dashed border-[var(--border-subtle)] text-xs text-[var(--text-muted)]">
              未检索到匹配的 skills.sh 技能，换个关键词试试。
            </div>
          )}
        </div>
      ) : (
        <div className="flex-1 min-w-0 space-y-4">
          {/* Top Row: Search + SkillOpt + Add Skill */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[240px] relative">
              <Search className="w-3.5 h-3.5 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索技能名称、CVE、漏洞类型、工具..."
                className="w-full pl-9 pr-4 py-2 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] outline-none focus:border-[var(--border-strong)] transition"
              />
            </div>

            <button
              type="button"
              onClick={onOpenOptModal}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] transition"
            >
              <Wand2 className="w-3.5 h-3.5 text-amber-300" />
              <span>SkillOpt ({stagedOptCount})</span>
            </button>

            <button
              type="button"
              onClick={onOpenAddSkillModal}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-xs font-medium hover:opacity-90 transition"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>添加技能</span>
            </button>
          </div>

          {/* Second Row: Orthogonal Filters */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <CapsuleSelect
                size="xs"
                value={stage}
                onChange={setStage}
                options={PTES_STAGE_OPTIONS}
                placeholder="环节"
              />
              <CapsuleSelect
                size="xs"
                value={envFilter}
                onChange={setEnvFilter}
                options={SKILL_ENV_OPTIONS}
                placeholder="环境"
              />
              <button
                type="button"
                onClick={() => setOfflineOnly((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] border transition ${
                  offlineOnly
                    ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                    : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                }`}
              >
                <WifiOff className="w-3 h-3" />
                <span>离线单兵就绪</span>
              </button>
              <span className="text-[11px] text-[var(--text-muted)] pl-1">
                {loading && !data ? "加载中..." : `${filteredItems.length} 项匹配`}
              </span>
            </div>

            <button
              type="button"
              onClick={onToggleRouter}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11px] border transition ${
                libState.router_enabled
                  ? "bg-emerald-500/12 border-emerald-500/35 text-emerald-300"
                  : "bg-[var(--bg-card)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
              }`}
              title="开启后通过路由元技能按需加载，不撑爆上下文"
            >
              <Link2 className="w-3 h-3" />
              <span>路由元技能: {libState.router_enabled ? "ON" : "OFF"}</span>
            </button>
          </div>

          {/* 3-Column Skill Card Grid (Figure 2 Layout) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {filteredItems.map((item) => {
              const catIcon =
                SKILL_CATEGORY_ICON_MAP[item.category] || (
                  <Sparkles className="w-4 h-4 shrink-0" />
                );
              const isInstalling = installingSlug === item.slug;
              return (
                <div
                  key={item.slug}
                  onClick={() => setDetailSlug(item.slug)}
                  className={`group rounded-2xl bg-[var(--bg-card)] hover:bg-[var(--bg-card-hover)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] p-4 flex flex-col justify-between gap-3 cursor-pointer transition min-h-[168px] ${
                    item.installed && !item.enabled ? "opacity-65" : ""
                  }`}
                >
                  <div className="space-y-2">
                    {/* Top: Linear Icon + Title */}
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <span className="mt-0.5 text-[var(--text-secondary)] group-hover:text-[var(--text-primary)] transition shrink-0">
                          {catIcon}
                        </span>
                        <div className="min-w-0">
                          <div className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                            {item.title}
                          </div>
                          <div className="text-[10px] font-mono text-[var(--text-muted)] truncate">
                            /{item.slug}
                          </div>
                        </div>
                      </div>
                      {item.audit_status === "fail" ? (
                        <span
                          title={item.audit_summary || "安全体检发现高危项"}
                          className="text-rose-400 shrink-0"
                        >
                          <ShieldAlert className="w-3.5 h-3.5" />
                        </span>
                      ) : item.audit_status === "warn" ? (
                        <span
                          title={item.audit_summary || "安全体检存在警告提示"}
                          className="text-amber-300 shrink-0"
                        >
                          <ShieldAlert className="w-3.5 h-3.5" />
                        </span>
                      ) : item.installed ? (
                        <span
                          title={item.audit_summary || "静态安全体检通过"}
                          className="text-emerald-400/80 shrink-0"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                        </span>
                      ) : null}
                    </div>

                    {/* Middle: 3-line Chinese Summary */}
                    <p className="text-xs text-[var(--text-secondary)] line-clamp-3 leading-relaxed">
                      {item.summary}
                    </p>
                  </div>

                  {/* Bottom: Real Author Avatar+Name (left) + 注入 & 安装/已安装 (right) */}
                  <div className="flex items-center justify-between gap-2 pt-2 border-t border-[var(--border-subtle)]/50">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <SkillAuthorAvatar
                        author={item.author}
                        source={item.source}
                        avatar={item.author_avatar}
                      />
                      <span className="text-[11px] text-[var(--text-muted)] truncate">
                        {item.author}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {item.installed && item.enabled && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onInsertPrompt(`@[skill:${item.slug}|${item.title}] `);
                          }}
                          className="px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] hover:bg-[var(--accent-primary)] hover:text-[var(--accent-fg)] border border-[var(--border-subtle)] text-[11px] text-[var(--text-primary)] transition"
                        >
                          注入
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={isInstalling}
                        onClick={(e) => void handleInstallBuiltin(e, item)}
                        className={`px-2.5 py-1 rounded-full text-[11px] font-medium border transition ${
                          !item.installed
                            ? "bg-[var(--bg-popover)] hover:bg-[var(--accent-primary)] hover:text-[var(--accent-fg)] border-[var(--border-strong)] text-[var(--text-primary)]"
                            : item.enabled
                              ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                              : "bg-zinc-500/10 border-zinc-500/25 text-zinc-400"
                        }`}
                      >
                        {isInstalling
                          ? "安装中..."
                          : !item.installed
                            ? "安装"
                            : item.enabled
                              ? "已安装"
                              : "已停用"}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {!loading && filteredItems.length === 0 && (
            <div className="py-16 text-center rounded-2xl border border-dashed border-[var(--border-subtle)] text-xs text-[var(--text-muted)]">
              当前筛选条件下暂无匹配技能，试试清空关键词或前往左侧「skills.sh 商店」在线检索。
            </div>
          )}
        </div>
      )}

      {/* Centered Skill Detail Modal */}
      <SkillDetailModal
        slug={detailSlug}
        onClose={() => setDetailSlug(null)}
        onInjectSkill={onInsertPrompt}
        onTriggerOpt={onTriggerOpt}
        onChanged={() => void reload()}
        onStatusToast={onStatusToast}
      />
    </div>
  );
};
