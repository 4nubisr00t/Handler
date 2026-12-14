import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  cancelActiveTask,
  cancelBackgroundTask,
  compactRunContext,
  createWorkspace,
  deleteWorkspace,
  getBootstrapState,
  getCapabilityCheckpoint,
  getGraph,
  getProjectMeta,
  getRunContextUsage,
  getRunObservability,
  getTeamStatus,
  injectRunUserMessage,
  launchTask,
  listChatMessages,
  listPendingUserInjections,
  listRunBackgroundTasks,
  listRuns,
  listSubagents,
  listWorkspaceFiles,
  openLocalPath,
  renameRun,
  renameWorkspace,
  reorderRuns,
  reorderWorkspaces,
  saveProjectMeta,
  setDefaultJevGuardMode,
  setRunPinned,
  deleteRun,
  signalFrontendReady,
  subscribeArsenalUpdated,
  subscribeBackgroundTasksUpdated,
  subscribeContextUpdated,
  subscribeGraphEvents,
  subscribeRunWorkspaceBound,
  subscribeSubagentsUpdated,
  subscribeSwarmEvents,
  subscribeTaskStreamEvents,
  subscribeTeamEvents,
  subscribeUpdateProgress,
  subscribeUserInjectionUpdated,
  toggleEgressLock,
  updateSessionModelState,
} from "./api/bridge";
import { ArsenalView } from "./components/ArsenalView";
import type { BackgroundTaskItem } from "./components/BackgroundTasksDrawer";
import { Composer } from "./components/Composer";
import { CreateProjectModal } from "./components/CreateProjectModal";
import { GlobalSearchModal } from "./components/GlobalSearchModal";
import { HostsView } from "./components/HostsView";
import { KnowledgeBaseView } from "./components/KnowledgeBaseView";
import { ProjectOverview } from "./components/ProjectOverview";
import {
  ProjectSettingsModal,
  type ProjectSettingsTab,
} from "./components/ProjectSettingsModal";
import { SettingsView } from "./components/SettingsView";
import { Sidebar } from "./components/Sidebar";
import { TeamRoomModal } from "./components/TeamRoomModal";
import { TaskWorkbenchView } from "./components/TaskWorkbenchView";
import { TitleBar, type OpenTabItem } from "./components/TitleBar";
import { WelcomeView } from "./components/WelcomeView";
import type {
  ActivityLogEntry,
  AppSurface,
  ArsenalTab,
  BackgroundTaskDto,
  CapabilityCheckpoint,
  ChatMessageRecord,
  ContextWindowSize,
  DesktopBootstrapState,
  DrawerTab,
  ExecutionMode,
  ExecutionStepRecord,
  InjectedUserMessageDto,
  JevGuardMode,
  ProjectMetaDto,
  ReasoningEffort,
  ResearchGraph,
  RunContextUsage,
  RunRecord,
  SessionCapabilityRecord,
  SpaceMode,
  SubagentSummaryDto,
  TaskStreamEvent,
  ThemeMode,
  UpdateDownloadProgressEvent,
  WorkspaceFileDto,
} from "./types/handler";

function localGreeting(): string {
  const hour = new Date().getHours();
  if (hour < 6) return "夜深了, Rockey";
  if (hour < 12) return "早上好, Rockey";
  if (hour < 18) return "下午好, Rockey";
  return "晚上好, Rockey";
}

interface LiveRunStreamState {
  running: boolean;
  events: TaskStreamEvent[];
  optimisticMessages: ChatMessageRecord[];
}

export function App() {
  const [bootstrap, setBootstrap] = useState<DesktopBootstrapState | null>(null);
  const [selectedWorkspace, setSelectedWorkspace] = useState<string>("");
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [graph, setGraph] = useState<ResearchGraph | null>(null);
  const [workspaceFiles, setWorkspaceFiles] = useState<WorkspaceFileDto[]>([]);
  const [checkpoint, setCheckpoint] = useState<CapabilityCheckpoint | null>(null);

  // Navigation & Borderless Layout State
  const [surface, setSurface] = useState<AppSurface>("welcome");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => {
    try {
      const saved = Number(window.localStorage.getItem("handler.layout.sidebarWidth"));
      if (Number.isFinite(saved) && saved >= 200 && saved <= 420) return saved;
    } catch {
      // ignore storage errors
    }
    return 260;
  });
  const [rightDrawerWidth, setRightDrawerWidth] = useState<number>(() => {
    try {
      const saved = Number(window.localStorage.getItem("handler.layout.rightDrawerWidth"));
      if (Number.isFinite(saved) && saved >= 260 && saved <= 840) return saved;
    } catch {
      // ignore storage errors
    }
    return 440;
  });
  const [resizingLeft, setResizingLeft] = useState(false);
  const sidebarAsideRef = useRef<HTMLElement | null>(null);
  const [spaceMode, setSpaceMode] = useState<SpaceMode>("personal");
  const [rightDrawerOpen, setRightDrawerOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>("graph");
  const [openTabs, setOpenTabs] = useState<OpenTabItem[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [teamModalOpen, setTeamModalOpen] = useState(false);
  const [createProjectOpen, setCreateProjectOpen] = useState(false);
  const [drilledProjectPath, setDrilledProjectPath] = useState<string | null>(null);
  const [projectSettingsOpen, setProjectSettingsOpen] = useState(false);
  const [projectSettingsTab, setProjectSettingsTab] =
    useState<ProjectSettingsTab>("basics");
  const [projectSettingsMemorySlug, setProjectSettingsMemorySlug] =
    useState<string | null>(null);
  const [projectMetaNonce, setProjectMetaNonce] = useState(0);
  const [arsenalInitialTab, setArsenalInitialTab] = useState<ArsenalTab | undefined>(
    undefined,
  );
  const [subagents, setSubagents] = useState<SubagentSummaryDto[]>([]);
  const [runBackgroundTasks, setRunBackgroundTasks] = useState<BackgroundTaskDto[]>([]);
  const [pendingInjections, setPendingInjections] = useState<InjectedUserMessageDto[]>([]);
  const [sessionCapabilities, setSessionCapabilities] = useState<SessionCapabilityRecord[]>([]);
  const [executionSteps, setExecutionSteps] = useState<ExecutionStepRecord[]>([]);
  const [operatorName, setOperatorName] = useState("Captain");
  const [toast, setToast] = useState<string | null>(null);

  // Composer State (v0.6.1 6-dimensional persisted state: Session > Project > Global)
  const savedGlobalSixDim = useMemo(() => {
    try {
      const raw = window.localStorage.getItem("handler.sixdim.global.v061");
      if (raw) return JSON.parse(raw) as Partial<{
        model_id: string;
        group: string;
        subagent_model_id: string;
        effort: ReasoningEffort;
        context_tier: ContextWindowSize;
        mode: ExecutionMode;
        jev_guard_mode: JevGuardMode;
      }>;
    } catch {
      // ignore storage errors
    }
    return {};
  }, []);

  const [prompt, setPrompt] = useState("");
  const [target, setTarget] = useState("");
  const [goal, setGoal] = useState("");
  const [selectedHostEnv, setSelectedHostEnv] = useState("wsl_kali");
  const [executionMode, setExecutionMode] = useState<ExecutionMode>(
    savedGlobalSixDim.mode ?? "solo",
  );
  const [reasoningEffort, setReasoningEffort] = useState<ReasoningEffort>(
    savedGlobalSixDim.effort ?? "high",
  );
  const [contextBudget, setContextBudget] = useState<ContextWindowSize>(
    savedGlobalSixDim.context_tier ?? "128K",
  );
  const [selectedGroup, setSelectedGroup] = useState(
    savedGlobalSixDim.group ?? "offline_solo",
  );
  const [selectedModelLabel, setSelectedModelLabel] = useState(
    savedGlobalSixDim.model_id ?? "auto/offline_solo",
  );
  const [subagent, setSubagent] = useState(
    savedGlobalSixDim.subagent_model_id ?? "follow",
  );
  const [jevGuardMode, setJevGuardMode] = useState<JevGuardMode>(
    savedGlobalSixDim.jev_guard_mode ?? "request_review",
  );
  const projectMetaCacheRef = useRef<Map<string, ProjectMetaDto>>(new Map());
  const [liveStreamsByRunId, setLiveStreamsByRunId] = useState<
    Record<string, LiveRunStreamState>
  >({});

  const [logs, setLogs] = useState<ActivityLogEntry[]>([]);
  const [terminalOutput, setTerminalOutput] = useState("");
  const [chatMessages, setChatMessages] = useState<ChatMessageRecord[]>([]);
  const [contextUsage, setContextUsage] = useState<RunContextUsage | null>(null);
  const [compactingContext, setCompactingContext] = useState(false);
  const [updateDownloadProgress, setUpdateDownloadProgress] =
    useState<UpdateDownloadProgressEvent | null>(null);

  const selectedRunIdRef = useRef<string | null>(null);
  const selectedWorkspaceRef = useRef<string>("");
  const wsRefreshSeqRef = useRef(0);
  const lastLoadedWsRef = useRef<string>("");
  const runsRef = useRef<RunRecord[]>([]);
  const bootstrapRef = useRef<DesktopBootstrapState | null>(null);
  const streamEventIdsByRunRef = useRef<Map<string, Set<string>>>(new Map());

  useEffect(() => {
    selectedWorkspaceRef.current = selectedWorkspace;
  }, [selectedWorkspace]);

  // Reclaim finished non-active run stream caches when switching tasks to keep RAM flat
  useEffect(() => {
    setLiveStreamsByRunId((prev) => {
      let changed = false;
      const next: Record<string, LiveRunStreamState> = {};
      for (const [rid, st] of Object.entries(prev)) {
        if (st.running || rid === selectedRunId) {
          next[rid] = st;
        } else {
          changed = true;
          streamEventIdsByRunRef.current.delete(rid);
        }
      }
      return changed ? next : prev;
    });
  }, [selectedRunId]);
  const runDraftsRef = useRef<
    Map<string, { target: string; goal: string; prompt: string }>
  >(new Map());
  const refreshActiveGraphRef = useRef<() => Promise<void>>(async () => {});
  const appendLogRef = useRef<
    (kind: ActivityLogEntry["kind"], title: string, detail: string) => void
  >(() => {});

  useEffect(() => {
    selectedRunIdRef.current = selectedRunId;
    if (!selectedRunId) {
      setSubagents([]);
      setRunBackgroundTasks([]);
      setPendingInjections([]);
      return;
    }
    const targetRid = selectedRunId;
    void listSubagents(targetRid)
      .then((rows) => {
        if (selectedRunIdRef.current === targetRid) setSubagents(rows);
      })
      .catch(() => {});
    void listRunBackgroundTasks(targetRid)
      .then((rows) => {
        if (selectedRunIdRef.current === targetRid) setRunBackgroundTasks(rows);
      })
      .catch(() => {});
    void listPendingUserInjections(targetRid)
      .then((rows) => {
        if (selectedRunIdRef.current === targetRid) setPendingInjections(rows);
      })
      .catch(() => {});
  }, [selectedRunId]);

  useEffect(() => {
    if (!selectedRunId) return;
    if (drawerTab === "subagents") {
      const targetRid = selectedRunId;
      void listSubagents(targetRid)
        .then((rows) => {
          if (selectedRunIdRef.current === targetRid) setSubagents(rows);
        })
        .catch(() => {});
    } else if (drawerTab === "background_tasks") {
      const targetRid = selectedRunId;
      void listRunBackgroundTasks(targetRid)
        .then((rows) => {
          if (selectedRunIdRef.current === targetRid) setRunBackgroundTasks(rows);
        })
        .catch(() => {});
    }
  }, [drawerTab, selectedRunId]);

  useEffect(() => {
    runsRef.current = runs;
  }, [runs]);

  useEffect(() => {
    bootstrapRef.current = bootstrap;
  }, [bootstrap]);

  useEffect(() => {
    if (surface === "task" && selectedRunId) {
      runDraftsRef.current.set(selectedRunId, { target, goal, prompt });
    }
  }, [surface, selectedRunId, target, goal, prompt]);

  const runningRunIds = useMemo(() => {
    const ids = new Set<string>();
    for (const [rid, entry] of Object.entries(liveStreamsByRunId)) {
      if (entry.running) ids.add(rid);
    }
    return ids;
  }, [liveStreamsByRunId]);

  const activeLiveStream =
    surface === "task" && selectedRunId ? liveStreamsByRunId[selectedRunId] : undefined;
  const running = Boolean(activeLiveStream?.running);
  const taskStreamEvents = activeLiveStream?.events ?? [];

  const displayedChatMessages = useMemo(() => {
    if (surface !== "task" || !selectedRunId) return chatMessages;
    const live = liveStreamsByRunId[selectedRunId];
    if (!live || live.optimisticMessages.length === 0) return chatMessages;
    const extras = live.optimisticMessages.filter(
      (om) => !chatMessages.some((m) => m.role === om.role && m.content === om.content),
    );
    return extras.length > 0 ? [...chatMessages, ...extras] : chatMessages;
  }, [surface, selectedRunId, chatMessages, liveStreamsByRunId]);

  const pushToast = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const id = window.setTimeout(() => setToast(null), 4000);
    return () => window.clearTimeout(id);
  }, [toast]);

  const appendLog = useCallback(
    (kind: ActivityLogEntry["kind"], title: string, detail: string) => {
      const entry: ActivityLogEntry = {
        id: `${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
        timestamp: new Date().toLocaleTimeString(),
        kind,
        title,
        detail,
      };
      setLogs((prev) => [entry, ...prev].slice(0, 120));
    },
    [],
  );

  // Apply Theme & Density
  const applyTheme = useCallback(
    (theme: ThemeMode, density: "comfortable" | "compact") => {
      document.documentElement.setAttribute("data-theme", theme);
      document.documentElement.setAttribute("data-density", density);
    },
    [],
  );

  const mergeBootstrapPreservingStandalone = useCallback(
    (boot: DesktopBootstrapState) => {
      setBootstrap((prev) => {
        if (!prev) return boot;
        const incoming = boot.standalone_runs ?? [];
        const incomingIds = new Set(incoming.map((it) => it.run.id));
        const merged = [...incoming];
        // Preserve any optimistic/running standalone runs that haven't flushed to disk yet
        for (const oldItem of prev.standalone_runs ?? []) {
          if (
            !incomingIds.has(oldItem.run.id) &&
            oldItem.run.status === "running"
          ) {
            merged.push(oldItem);
          }
        }
        merged.sort((a, b) => {
          const pinDiff = Number(Boolean(b.run.pinned)) - Number(Boolean(a.run.pinned));
          if (pinDiff !== 0) return pinDiff;
          return (b.run.created_at || "").localeCompare(a.run.created_at || "");
        });
        return { ...boot, standalone_runs: merged };
      });
    },
    [],
  );

  const refreshBootstrap = useCallback(async () => {
    const boot = await getBootstrapState();
    mergeBootstrapPreservingStandalone(boot);
    applyTheme(boot.general_settings.theme, boot.general_settings.density);
    if (
      boot.host_environments.length > 0 &&
      !boot.host_environments.some((h) => h.id === selectedHostEnv)
    ) {
      setSelectedHostEnv(boot.host_environments[0].id);
    }
    if (boot.routing_groups.length > 0) {
      setSelectedGroup((prev) =>
        boot.routing_groups.some((g) => g.name === prev)
          ? prev
          : boot.routing_groups[0].name,
      );
      setSelectedModelLabel((prev) => prev || `auto/${boot.routing_groups[0].name}`);
    }
    if (boot.jev_config?.default_jev_guard_mode && !savedGlobalSixDim.jev_guard_mode) {
      setJevGuardMode(boot.jev_config.default_jev_guard_mode);
    }
  }, [applyTheme, selectedHostEnv, savedGlobalSixDim.jev_guard_mode]);

  // Helper: apply 6-dim parameters cleanly with priority Session (Run) > Project (ProjectMeta) > Global
  const applySixDimInheritance = useCallback(
    (run?: RunRecord | null, projMeta?: ProjectMetaDto | null) => {
      const globalDefaultJev =
        bootstrapRef.current?.jev_config?.default_jev_guard_mode ?? "request_review";
      const nextModel =
        run?.model_id ||
        projMeta?.default_model_id ||
        savedGlobalSixDim.model_id ||
        null;
      const nextSub =
        run?.subagent_model_id ||
        projMeta?.default_subagent_model_id ||
        savedGlobalSixDim.subagent_model_id ||
        null;
      const nextEffort = (run?.effort ||
        projMeta?.default_effort ||
        savedGlobalSixDim.effort ||
        null) as ReasoningEffort | null;
      const nextCtx = (run?.context_tier ||
        projMeta?.default_context_tier ||
        savedGlobalSixDim.context_tier ||
        null) as ContextWindowSize | null;
      const nextMode = (run?.execution_mode ||
        projMeta?.default_mode ||
        savedGlobalSixDim.mode ||
        null) as ExecutionMode | null;
      const nextJev = (run?.jev_guard_mode ||
        projMeta?.default_jev_mode ||
        savedGlobalSixDim.jev_guard_mode ||
        globalDefaultJev) as JevGuardMode;

      if (nextModel) setSelectedModelLabel(nextModel);
      if (nextSub) setSubagent(nextSub);
      if (nextEffort) setReasoningEffort(nextEffort);
      if (nextCtx) setContextBudget(nextCtx);
      if (nextMode) setExecutionMode(nextMode);
      if (nextJev) setJevGuardMode(nextJev);
    },
    [savedGlobalSixDim],
  );

  // Helper: persist 6-dim parameter changes immediately across Global localStorage, ProjectMeta, and Session SQLite
  const persistSixDimChange = useCallback(
    (patch: {
      model_id?: string;
      group?: string;
      subagent_model_id?: string;
      effort?: ReasoningEffort;
      context_tier?: ContextWindowSize;
      mode?: ExecutionMode;
      jev_guard_mode?: JevGuardMode;
    }) => {
      const merged = {
        model_id: patch.model_id ?? selectedModelLabel,
        group: patch.group ?? selectedGroup,
        subagent_model_id: patch.subagent_model_id ?? subagent,
        effort: patch.effort ?? reasoningEffort,
        context_tier: patch.context_tier ?? contextBudget,
        mode: patch.mode ?? executionMode,
        jev_guard_mode: patch.jev_guard_mode ?? jevGuardMode,
      };
      try {
        window.localStorage.setItem("handler.sixdim.global.v061", JSON.stringify(merged));
      } catch {
        // ignore storage errors
      }
      const wsPath = selectedWorkspaceRef.current;
      const rid = selectedRunIdRef.current;
      if (wsPath && rid) {
        void updateSessionModelState({
          workspace_path: wsPath,
          run_id: rid,
          model_id: merged.model_id,
          subagent_model_id: merged.subagent_model_id,
          effort: merged.effort,
          context_tier: merged.context_tier,
          mode: merged.mode,
          jev_guard_mode: merged.jev_guard_mode,
          save_as_project_default: true,
        })
          .then((updatedRun) => {
            setRuns((prev) => prev.map((r) => (r.id === updatedRun.id ? updatedRun : r)));
          })
          .catch(() => {});
      } else if (wsPath) {
        const cached = projectMetaCacheRef.current.get(wsPath);
        const baseMeta: ProjectMetaDto = cached ?? {
          scope: "",
          custom_prompt: "",
          memory_summary: "",
        };
        const nextMeta: ProjectMetaDto = {
          ...baseMeta,
          default_model_id: merged.model_id,
          default_subagent_model_id: merged.subagent_model_id,
          default_effort: merged.effort,
          default_context_tier: merged.context_tier,
          default_mode: merged.mode,
          default_jev_mode: merged.jev_guard_mode,
        };
        projectMetaCacheRef.current.set(wsPath, nextMeta);
        void saveProjectMeta(wsPath, nextMeta).catch(() => {});
      }
    },
    [
      selectedModelLabel,
      selectedGroup,
      subagent,
      reasoningEffort,
      contextBudget,
      executionMode,
      jevGuardMode,
    ],
  );

  const refreshWorkspaceData = useCallback(async (wsPath: string, preferRunId?: string | null) => {
    if (!wsPath) {
      setRuns([]);
      setWorkspaceFiles([]);
      return;
    }
    const seq = ++wsRefreshSeqRef.current;
    if (lastLoadedWsRef.current !== wsPath) {
      lastLoadedWsRef.current = wsPath;
      setRuns([]);
      setWorkspaceFiles([]);
    }
    const [runList, files, projMeta] = await Promise.all([
      listRuns(wsPath).catch(() => [] as RunRecord[]),
      listWorkspaceFiles(wsPath).catch(() => [] as WorkspaceFileDto[]),
      getProjectMeta(wsPath).catch(() => null),
    ]);
    if (projMeta) {
      projectMetaCacheRef.current.set(wsPath, projMeta);
    }
    if (wsRefreshSeqRef.current !== seq) {
      return;
    }
    setRuns(runList);
    setWorkspaceFiles(files);

    const targetRunId =
      preferRunId && runList.some((r) => r.id === preferRunId)
        ? preferRunId
        : runList[0]?.id ?? null;
    const matchedTargetRun = targetRunId
      ? runList.find((r) => r.id === targetRunId) ?? null
      : null;
    applySixDimInheritance(matchedTargetRun, projMeta);

    const budgetMap: Record<ContextWindowSize, number> = {
      "16K": 16384,
      "32K": 32768,
      "64K": 65536,
      "128K": 131072,
      "256K": 262144,
      "512K": 524288,
      "1M": 1048576,
    };
    const maxCtx = budgetMap[contextBudget] ?? 262144;

    if (targetRunId) {
      setSelectedRunId(targetRunId);
      const [g, cp, usage, obs] = await Promise.all([
        getGraph(wsPath, targetRunId).catch(() => null),
        getCapabilityCheckpoint(wsPath, targetRunId).catch(() => null),
        getRunContextUsage(wsPath, targetRunId, maxCtx).catch(() => null),
        getRunObservability(wsPath, targetRunId).catch(() => null),
      ]);
      setGraph(g);
      setCheckpoint(cp);
      setContextUsage(usage);
      setSessionCapabilities(obs?.capabilities ?? []);
      setExecutionSteps(obs?.steps ?? []);
    } else {
      setSelectedRunId(null);
      setGraph(null);
      setCheckpoint(null);
      setContextUsage(null);
      setSessionCapabilities([]);
      setExecutionSteps([]);
    }
  }, [contextBudget, applySixDimInheritance]);

  useEffect(() => {
    void refreshBootstrap().finally(() => {
      void signalFrontendReady();
    });
  }, []);

  useEffect(() => {
    if (selectedWorkspace) {
      // Evict stale graph & checkpoint state when switching workspaces to keep memory minimal.
      setGraph(null);
      setCheckpoint(null);
      void refreshWorkspaceData(selectedWorkspace, selectedRunId);
    }
  }, [selectedWorkspace]);

  useEffect(() => {
    if (!selectedWorkspace || !selectedRunId) return;
    const budgetMap: Record<ContextWindowSize, number> = {
      "16K": 16384,
      "32K": 32768,
      "64K": 65536,
      "128K": 131072,
      "256K": 262144,
      "512K": 524288,
      "1M": 1048576,
    };
    const maxCtx = budgetMap[contextBudget] ?? 262144;
    void getRunContextUsage(selectedWorkspace, selectedRunId, maxCtx)
      .then(setContextUsage)
      .catch(() => {});
  }, [selectedWorkspace, selectedRunId, contextBudget]);

  const refreshActiveGraph = useCallback(async () => {
    if (!selectedWorkspace || !selectedRunId) return;
    const budgetMap: Record<ContextWindowSize, number> = {
      "16K": 16384,
      "32K": 32768,
      "64K": 65536,
      "128K": 131072,
      "256K": 262144,
      "512K": 524288,
      "1M": 1048576,
    };
    const maxCtx = budgetMap[contextBudget] ?? 262144;
    const [g, cp, files, usage, obs] = await Promise.all([
      getGraph(selectedWorkspace, selectedRunId).catch(() => null),
      getCapabilityCheckpoint(selectedWorkspace, selectedRunId).catch(() => null),
      listWorkspaceFiles(selectedWorkspace).catch(() => [] as WorkspaceFileDto[]),
      getRunContextUsage(selectedWorkspace, selectedRunId, maxCtx).catch(() => null),
      getRunObservability(selectedWorkspace, selectedRunId).catch(() => null),
    ]);
    setGraph(g);
    setCheckpoint(cp);
    setWorkspaceFiles(files);
    setContextUsage(usage);
    if (obs) {
      setSessionCapabilities(obs.capabilities);
      setExecutionSteps(obs.steps);
    }
  }, [selectedWorkspace, selectedRunId, contextBudget]);

  useEffect(() => {
    refreshActiveGraphRef.current = refreshActiveGraph;
  }, [refreshActiveGraph]);

  useEffect(() => {
    appendLogRef.current = appendLog;
  }, [appendLog]);

  useEffect(() => {
    try {
      window.localStorage.setItem("handler.layout.sidebarWidth", String(sidebarWidth));
    } catch {
      // ignore storage errors
    }
  }, [sidebarWidth]);

  useEffect(() => {
    try {
      window.localStorage.setItem(
        "handler.layout.rightDrawerWidth",
        String(rightDrawerWidth),
      );
    } catch {
      // ignore storage errors
    }
  }, [rightDrawerWidth]);

  const startLeftSidebarResize = useCallback(
    (e: React.PointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startX = e.clientX;
      const startWidth = sidebarAsideRef.current?.offsetWidth || sidebarWidth;
      let latestWidth = startWidth;
      let rafId = 0;
      setResizingLeft(true);
      const prevCursor = document.body.style.cursor;
      const prevSelect = document.body.style.userSelect;
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      const onMove = (ev: PointerEvent) => {
        const maxLeft = Math.min(420, Math.max(200, window.innerWidth - 480));
        latestWidth = Math.round(
          Math.max(200, Math.min(maxLeft, startWidth + (ev.clientX - startX))),
        );
        if (!rafId) {
          rafId = window.requestAnimationFrame(() => {
            rafId = 0;
            if (sidebarAsideRef.current) {
              sidebarAsideRef.current.style.width = `${latestWidth}px`;
            }
          });
        }
      };

      const cleanup = () => {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        setResizingLeft(false);
        setSidebarWidth(latestWidth);
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevSelect;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", cleanup);
        window.removeEventListener("pointercancel", cleanup);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", cleanup);
      window.addEventListener("pointercancel", cleanup);
    },
    [sidebarWidth],
  );

  // Global Ctrl+K Search Shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Subscribe once to Tauri Graph / Swarm / TaskStream / Context / Team / Update Events
  useEffect(() => {
    let disposed = false;
    const unlisteners: (() => void)[] = [];

    const register = (promise: Promise<() => void>) => {
      void promise.then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisteners.push(fn);
        }
      });
    };

    register(
      subscribeGraphEvents((ev) => {
        appendLogRef.current("graph", `Graph: ${ev.event}`, JSON.stringify(ev));
        void refreshActiveGraphRef.current();
      }),
    );

    register(
      subscribeSwarmEvents((ev) => {
        if (ev.event === "worker_output") {
          setTerminalOutput((prev) => `${prev}\n${ev.chunk}`.slice(-12000));
        } else {
          appendLogRef.current("swarm", `Swarm: ${ev.event}`, JSON.stringify(ev));
        }
      }),
    );

    register(
      subscribeTaskStreamEvents((ev) => {
        const rid = ev.run_id?.trim();
        if (!rid) return;
        const eid = ev.event_id?.trim();
        if (eid) {
          let seen = streamEventIdsByRunRef.current.get(rid);
          if (!seen) {
            seen = new Set();
            streamEventIdsByRunRef.current.set(rid, seen);
          }
          if (seen.has(eid)) {
            return;
          }
          seen.add(eid);
        }
        setLiveStreamsByRunId((prev) => {
          const cur: LiveRunStreamState = prev[rid] ?? {
            running: true,
            events: [],
            optimisticMessages: [],
          };
          let nextEvents: TaskStreamEvent[];
          if (ev.event === "thought_delta") {
            const last = cur.events[cur.events.length - 1];
            if (last && last.event === "thought_delta" && last.run_id === ev.run_id) {
              const merged = {
                ...last,
                text: last.text + ev.text,
                elapsed_ms: Math.max(last.elapsed_ms, ev.elapsed_ms),
              };
              nextEvents = [...cur.events.slice(0, -1), merged];
            } else {
              nextEvents = [...cur.events, ev];
            }
          } else if (ev.event === "content_delta") {
            const last = cur.events[cur.events.length - 1];
            if (last && last.event === "content_delta" && last.run_id === ev.run_id) {
              const merged = {
                ...last,
                text: last.text + ev.text,
              };
              nextEvents = [...cur.events.slice(0, -1), merged];
            } else {
              nextEvents = [...cur.events, ev];
            }
          } else {
            nextEvents = [...cur.events, ev];
          }
          return {
            ...prev,
            [rid]: {
              ...cur,
              events: nextEvents,
            },
          };
        });
      }),
    );

    register(
      subscribeContextUpdated((usage) => {
        if (!selectedRunIdRef.current || usage.run_id === selectedRunIdRef.current) {
          setContextUsage(usage);
        }
      }),
    );

    register(
      subscribeSubagentsUpdated((payload) => {
        const activeRid = selectedRunIdRef.current;
        if (!activeRid || payload.run_id === activeRid) {
          void listSubagents(activeRid ?? payload.run_id)
            .then((rows) => {
              if (!selectedRunIdRef.current || selectedRunIdRef.current === (activeRid ?? payload.run_id)) {
                setSubagents(rows);
              }
            })
            .catch(() => {});
        }
      }),
    );

    register(
      subscribeBackgroundTasksUpdated((payload) => {
        const activeRid = selectedRunIdRef.current;
        if (activeRid && payload.run_id === activeRid) {
          setRunBackgroundTasks(payload.tasks);
        }
      }),
    );

    register(
      subscribeUserInjectionUpdated((payload) => {
        const activeRid = selectedRunIdRef.current;
        if (activeRid && payload.run_id === activeRid) {
          setPendingInjections(payload.pending);
        }
      }),
    );

    register(
      subscribeRunWorkspaceBound((ev) => {
        const wsPath = ev.workspace_path?.trim();
        const rid = ev.run_id?.trim();
        if (!wsPath || !rid) return;
        setOpenTabs((prev) =>
          prev.map((t) =>
            t.runId === rid
              ? {
                  ...t,
                  workspacePath: wsPath,
                  label: ev.title ? ev.title.slice(0, 18) : t.label,
                }
              : t,
          ),
        );
        setBootstrap((prev) => {
          if (!prev) return prev;
          const nextStandalone = (prev.standalone_runs ?? []).map((it) =>
            it.run.id === rid
              ? {
                  ...it,
                  workspace_path: wsPath,
                  run: ev.title ? { ...it.run, title: ev.title } : it.run,
                }
              : it,
          );
          return { ...prev, standalone_runs: nextStandalone };
        });
        if (selectedRunIdRef.current === rid) {
          selectedWorkspaceRef.current = wsPath;
          lastLoadedWsRef.current = wsPath;
          setSelectedWorkspace(wsPath);
          void listWorkspaceFiles(wsPath)
            .then((files) => {
              if (selectedWorkspaceRef.current === wsPath) {
                setWorkspaceFiles(files);
              }
            })
            .catch(() => {});
        }
      }),
    );

    register(
      subscribeTeamEvents((env) => {
        appendLogRef.current(
          "team",
          `Team [seq=${env.seq}] ${env.actor}`,
          JSON.stringify(env.event),
        );
        void getTeamStatus().then((st) => {
          setBootstrap((prev) => (prev ? { ...prev, team_status: st } : prev));
        });
        void refreshActiveGraphRef.current();
      }),
    );

    register(
      subscribeArsenalUpdated(() => {
        void getBootstrapState()
          .then((boot) => mergeBootstrapPreservingStandalone(boot))
          .catch(() => {});
      }),
    );

    register(
      subscribeUpdateProgress((ev) => {
        if (ev.status === "completed") {
          setUpdateDownloadProgress(null);
        } else {
          setUpdateDownloadProgress(ev);
        }
      }),
    );

    return () => {
      disposed = true;
      for (const un of unlisteners) {
        un();
      }
    };
  }, []);

  const openTaskSurface = useCallback(
    async (wsPath: string, runId: string, label?: string, runHint?: RunRecord | null) => {
      const cachedDraft = runDraftsRef.current.get(runId);
      const matchedRun =
        runHint ??
        runsRef.current.find((r) => r.id === runId) ??
        bootstrapRef.current?.standalone_runs?.find((s) => s.run.id === runId)?.run;
      const nextTarget = cachedDraft?.target ?? matchedRun?.target ?? "";
      const nextGoal = cachedDraft?.goal ?? matchedRun?.goal ?? "";
      const nextPrompt = cachedDraft?.prompt ?? "";
      runDraftsRef.current.set(runId, {
        target: nextTarget,
        goal: nextGoal,
        prompt: nextPrompt,
      });

      // Synchronously update refs & bump sequence so concurrent effects never wipe standalone files
      selectedWorkspaceRef.current = wsPath;
      selectedRunIdRef.current = runId;
      const openSeq = ++wsRefreshSeqRef.current;
      if (lastLoadedWsRef.current !== wsPath) {
        lastLoadedWsRef.current = wsPath;
      }

      setSelectedWorkspace(wsPath);
      setSelectedRunId(runId);
      setTarget(nextTarget);
      setGoal(nextGoal);
      setPrompt(nextPrompt);
      setSurface("task");
      setOpenTabs((prev) => {
        const nextLabel =
          label ||
          matchedRun?.title?.trim() ||
          matchedRun?.goal?.slice(0, 18) ||
          runId.slice(0, 14);
        if (prev.some((t) => t.runId === runId)) {
          return prev.map((t) =>
            t.runId === runId
              ? {
                  ...t,
                  workspacePath: wsPath || t.workspacePath,
                  label: label ? nextLabel : t.label,
                }
              : t,
          );
        }
        return [
          ...prev,
          {
            id: runId,
            runId,
            workspacePath: wsPath,
            label: nextLabel,
          },
        ];
      });
      setActiveTabId(runId);
      if (!wsPath) {
        setGraph(null);
        setCheckpoint(null);
        setContextUsage(null);
        setChatMessages([]);
        return;
      }
      const budgetMap: Record<ContextWindowSize, number> = {
        "16K": 16384,
        "32K": 32768,
        "64K": 65536,
        "128K": 131072,
        "256K": 262144,
        "512K": 524288,
        "1M": 1048576,
      };
      const maxCtx = budgetMap[contextBudget] ?? 262144;
      const [g, cp, usage, msgs, files, obs, projMeta] = await Promise.all([
        getGraph(wsPath, runId).catch(() => null),
        getCapabilityCheckpoint(wsPath, runId).catch(() => null),
        getRunContextUsage(wsPath, runId, maxCtx).catch(() => null),
        listChatMessages(wsPath, runId).catch(() => [] as ChatMessageRecord[]),
        wsPath
          ? listWorkspaceFiles(wsPath).catch(() => [] as WorkspaceFileDto[])
          : Promise.resolve([] as WorkspaceFileDto[]),
        getRunObservability(wsPath, runId).catch(() => null),
        getProjectMeta(wsPath).catch(() => null),
      ]);
      if (selectedRunIdRef.current && selectedRunIdRef.current !== runId) {
        return;
      }
      if (projMeta) {
        projectMetaCacheRef.current.set(wsPath, projMeta);
      }
      applySixDimInheritance(g?.run ?? matchedRun ?? null, projMeta);
      setGraph(g);
      setCheckpoint(cp);
      setContextUsage(usage);
      setChatMessages(msgs);
      setSessionCapabilities(obs?.capabilities ?? []);
      setExecutionSteps(obs?.steps ?? []);
      if (wsPath && selectedWorkspaceRef.current === wsPath && wsRefreshSeqRef.current === openSeq) {
        lastLoadedWsRef.current = wsPath;
        setWorkspaceFiles(files);
      }
    },
    [contextBudget, applySixDimInheritance],
  );

  const handleCompactContext = useCallback(async () => {
    if (!selectedWorkspace || !selectedRunId) {
      pushToast("当前无活跃任务图谱可压缩");
      return;
    }
    const budgetMap: Record<ContextWindowSize, number> = {
      "16K": 16384,
      "32K": 32768,
      "64K": 65536,
      "128K": 131072,
      "256K": 262144,
      "512K": 524288,
      "1M": 1048576,
    };
    const maxCtx = budgetMap[contextBudget] ?? 262144;
    setCompactingContext(true);
    try {
      const res = await compactRunContext(selectedWorkspace, selectedRunId, maxCtx);
      setContextUsage(res.usage);
      const beforePct = Math.round(
        (res.anchor.before_tokens / Math.max(1, res.usage.max_ctx)) * 100,
      );
      const afterPct = Math.round(res.usage.usage_ratio * 100);
      pushToast(
        `已完成图谱锚定无损压缩 (${beforePct}% → ${afterPct}%)：保留 ${res.anchor.preserved_confirmed_ids.length} 条 Confirmed 战果与 ${res.anchor.preserved_capability_ids.length} 项能力`,
      );
    } catch (e) {
      pushToast(`压缩上下文失败: ${String(e)}`);
    } finally {
      setCompactingContext(false);
    }
  }, [selectedWorkspace, selectedRunId, contextBudget, pushToast]);

  const handleLaunch = async () => {
    if (!bootstrap || !prompt.trim()) return;
    const trimmedPrompt = prompt.trim();
    const continueExistingRun = Boolean(
      surface === "task" && selectedRunId && selectedWorkspace,
    );
    const activeRunId = continueExistingRun ? selectedRunId : null;
    const effectiveRunId =
      activeRunId ??
      `run_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;
    const effectiveWsPath = continueExistingRun ? selectedWorkspace : selectedWorkspace;
    const draftTarget = target.trim();
    const effectiveGoal = goal.trim() || trimmedPrompt.slice(0, 80);

    runDraftsRef.current.set(effectiveRunId, {
      target: draftTarget,
      goal: effectiveGoal,
      prompt: "",
    });
    streamEventIdsByRunRef.current.set(effectiveRunId, new Set());

    const optimisticUserMsg: ChatMessageRecord = {
      id: `optimistic_user_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
      run_id: effectiveRunId,
      role: "user",
      content: trimmedPrompt,
      created_at: new Date().toISOString(),
    };

    setLiveStreamsByRunId((prev) => ({
      ...prev,
      [effectiveRunId]: {
        running: true,
        events: [],
        optimisticMessages: [
          ...(prev[effectiveRunId]?.optimisticMessages ?? []),
          optimisticUserMsg,
        ],
      },
    }));

    setPrompt("");
    setTerminalOutput("");
    if (!continueExistingRun) {
      setSelectedRunId(effectiveRunId);
      setChatMessages([]);
      setGraph(null);
      setContextUsage(null);
      const tabLabel = effectiveGoal.slice(0, 18) || effectiveRunId.slice(0, 14);
      setOpenTabs((prev) =>
        prev.some((t) => t.runId === effectiveRunId)
          ? prev
          : [
              ...prev,
              {
                id: effectiveRunId,
                runId: effectiveRunId,
                workspacePath: effectiveWsPath,
                label: tabLabel,
              },
            ],
      );
      setActiveTabId(effectiveRunId);
      // Optimistically insert standalone task into Sidebar immediately so it never disappears while running
      if (!effectiveWsPath) {
        const optimisticStandaloneRun: RunRecord = {
          id: effectiveRunId,
          target: draftTarget || effectiveGoal,
          goal: effectiveGoal,
          title: effectiveGoal.slice(0, 48),
          mode: bootstrap.runtime_mode,
          status: "running",
          model_profile: selectedModelLabel,
          created_at: new Date().toISOString(),
          pinned: false,
          sort_order: 0,
        };
        setBootstrap((prev) => {
          if (!prev) return prev;
          const existing = prev.standalone_runs ?? [];
          if (existing.some((it) => it.run.id === effectiveRunId)) return prev;
          return {
            ...prev,
            standalone_runs: [
              { run: optimisticStandaloneRun, workspace_path: "" },
              ...existing,
            ],
          };
        });
      }
    }
    setSurface("task");

    const tier =
      contextBudget === "1M"
        ? "tier5"
        : contextBudget === "512K"
          ? "tier4"
          : contextBudget === "256K"
            ? "tier3"
            : contextBudget === "128K" || contextBudget === "64K"
              ? "tier2"
              : "tier1";
    try {
      const res = await launchTask({
        workspace_path: effectiveWsPath,
        run_id: activeRunId,
        target: draftTarget,
        goal: effectiveGoal,
        prompt: trimmedPrompt,
        group_name: selectedGroup,
        tier,
        simulate: false,
        execution_mode: executionMode,
        reasoning_effort: reasoningEffort,
        subagent:
          executionMode === "master_worker" || executionMode === "swarm"
            ? subagent
            : null,
        context_budget: contextBudget,
        is_standalone: !effectiveWsPath,
        client_run_id: continueExistingRun ? null : effectiveRunId,
        model_label: selectedModelLabel,
        host_env: selectedHostEnv,
        jev_guard_mode: jevGuardMode,
      });
      await refreshBootstrap();
      const resolvedLabel = (res.title || effectiveGoal).slice(0, 18);
      setOpenTabs((prev) =>
        prev.map((t) =>
          t.runId === res.run_id
            ? { ...t, workspacePath: res.workspace_path, label: resolvedLabel }
            : t,
        ),
      );
      if (selectedRunIdRef.current === res.run_id) {
        setSelectedWorkspace(res.workspace_path);
        await refreshWorkspaceData(res.workspace_path, res.run_id);
        await openTaskSurface(res.workspace_path, res.run_id, resolvedLabel);
      }
      setLiveStreamsByRunId((prev) => {
        const cur = prev[res.run_id];
        if (!cur) return prev;
        return {
          ...prev,
          [res.run_id]: {
            running: false,
            events: [],
            optimisticMessages: [],
          },
        };
      });
    } catch (e) {
      pushToast(`执行失败: ${String(e)}`);
      appendLog("error", "Launch Error", String(e));
      const errMsg: ChatMessageRecord = {
        id: `err_${Date.now()}`,
        run_id: effectiveRunId,
        role: "assistant",
        content: `⚠️ 执行出错：\`${String(e)}\``,
        created_at: new Date().toISOString(),
      };
      setBootstrap((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          standalone_runs: (prev.standalone_runs ?? []).filter(
            (it) => !(it.run.id === effectiveRunId && !it.workspace_path),
          ),
        };
      });
      setLiveStreamsByRunId((prev) => {
        const cur = prev[effectiveRunId] ?? {
          running: false,
          events: [],
          optimisticMessages: [],
        };
        return {
          ...prev,
          [effectiveRunId]: {
            ...cur,
            running: false,
            optimisticMessages: [...cur.optimisticMessages, errMsg],
          },
        };
      });
    } finally {
      setLiveStreamsByRunId((prev) => {
        const cur = prev[effectiveRunId];
        if (!cur || !cur.running) return prev;
        return {
          ...prev,
          [effectiveRunId]: { ...cur, running: false },
        };
      });
    }
  };

  const handleInjectMessage = async () => {
    const rid = selectedRunIdRef.current;
    const text = prompt.trim();
    if (!rid || !text) return;
    setPrompt("");
    const wsPath = selectedWorkspaceRef.current || selectedWorkspace || "";
    const optimisticInjected: ChatMessageRecord = {
      id: `optimistic_inj_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
      run_id: rid,
      role: "user",
      content: text,
      created_at: new Date().toISOString(),
    };
    setLiveStreamsByRunId((prev) => {
      const cur = prev[rid] ?? {
        running: true,
        events: [],
        optimisticMessages: [],
      };
      return {
        ...prev,
        [rid]: {
          ...cur,
          optimisticMessages: [...cur.optimisticMessages, optimisticInjected],
        },
      };
    });
    try {
      const dto = await injectRunUserMessage(wsPath, rid, text);
      setPendingInjections((prev) =>
        prev.some((p) => p.id === dto.id) ? prev : [...prev, dto],
      );
      pushToast("已插入补充对话，Agent 将在下一步实时吸收");
    } catch (e) {
      pushToast(`插入对话失败: ${String(e)}`);
    }
  };

  const handleCancel = async () => {
    const rid = selectedRunIdRef.current;
    if (!rid) return;
    await cancelActiveTask(rid);
    pushToast("正在安全中断并保存当前全部执行记录...");
  };

  const activeWsObj = useMemo(
    () =>
      bootstrap?.workspaces.find((w) => w.path === selectedWorkspace) ??
      bootstrap?.workspaces[0] ?? {
        slug: "default",
        path: selectedWorkspace || "~/.handler/workspaces/default",
        created_at: new Date().toISOString(),
        run_count: 0,
      },
    [bootstrap, selectedWorkspace],
  );

  if (!bootstrap) {
    return (
      <div className="h-screen w-screen flex items-center justify-center bg-[#212121] text-zinc-300 text-xs font-mono">
        正在初始化 Handler v0.6.4 工作台与 6520 本地路由网关...
      </div>
    );
  }

  const composerElement = (
    <Composer
      prompt={prompt}
      onPromptChange={setPrompt}
      target={target}
      onTargetChange={setTarget}
      goal={goal}
      onGoalChange={setGoal}
      workspaces={bootstrap.workspaces.filter((w) => !w.is_standalone)}
      selectedWorkspace={selectedWorkspace}
      onSelectWorkspace={(wsPath) => {
        setSelectedWorkspace(wsPath);
        if (wsPath) {
          void refreshWorkspaceData(wsPath);
        } else {
          setRuns([]);
          setSelectedRunId(null);
          setGraph(null);
          setChatMessages([]);
        }
      }}
      defaultWorkDir={bootstrap.general_settings.default_work_dir ?? "~/handler-work"}
      hostEnvironments={bootstrap.host_environments}
      selectedHostEnv={selectedHostEnv}
      onSelectHostEnv={setSelectedHostEnv}
      egressLocked={bootstrap.gateway_status.egress_locked}
      onToggleEgressLock={async () => {
        await toggleEgressLock(!bootstrap.gateway_status.egress_locked);
        await refreshBootstrap();
      }}
      executionMode={executionMode}
      onChangeExecutionMode={(m) => {
        setExecutionMode(m);
        persistSixDimChange({ mode: m });
      }}
      reasoningEffort={reasoningEffort}
      onChangeReasoningEffort={(e) => {
        setReasoningEffort(e);
        persistSixDimChange({ effort: e });
      }}
      contextBudget={contextBudget}
      onChangeContextBudget={(c) => {
        setContextBudget(c);
        persistSixDimChange({ context_tier: c });
      }}
      routingGroups={bootstrap.routing_groups}
      providers={bootstrap.providers ?? []}
      selectedGroup={selectedGroup}
      onChangeGroup={(g) => {
        setSelectedGroup(g);
        persistSixDimChange({ group: g });
      }}
      selectedModelLabel={selectedModelLabel}
      onChangeModelLabel={(lbl) => {
        setSelectedModelLabel(lbl);
        persistSixDimChange({ model_id: lbl });
      }}
      subagent={subagent}
      onChangeSubagent={(s) => {
        setSubagent(s);
        persistSixDimChange({ subagent_model_id: s });
      }}
      jevGuardMode={jevGuardMode}
      defaultJevGuardMode={bootstrap.jev_config?.default_jev_guard_mode ?? "request_review"}
      onChangeJevGuardMode={(m) => {
        setJevGuardMode(m);
        persistSixDimChange({ jev_guard_mode: m });
      }}
      onSetDefaultJevGuardMode={(m) => {
        void setDefaultJevGuardMode(m)
          .then(async () => {
            await refreshBootstrap();
            pushToast(`已将「${m}」设为全局默认执行权限模式`);
          })
          .catch((e) => pushToast(`保存全局默认权限失败: ${String(e)}`));
      }}
      externalAgents={bootstrap.external_agents}
      skills={bootstrap.skills}
      graphNodes={graph?.nodes ?? []}
      running={running}
      onSend={() => void handleLaunch()}
      onInjectMessage={() => void handleInjectMessage()}
      pendingInjections={pendingInjections}
      onCancel={() => void handleCancel()}
      onFileUploaded={(f) => setWorkspaceFiles((prev) => [f, ...prev])}
      onStatusToast={pushToast}
      compact={surface === "task"}
      contextUsage={contextUsage}
      compactingContext={compactingContext}
      onCompactContext={selectedRunId ? handleCompactContext : undefined}
    />
  );

  return (
    <div className="h-screen w-screen flex flex-col overflow-hidden bg-[var(--bg-rail)] text-[var(--text-primary)]">
      {/* Borderless Window TitleBar */}
      <TitleBar
        openTabs={openTabs}
        activeTabId={activeTabId}
        runningRunIds={runningRunIds}
        currentSubagentCount={selectedRunId ? subagents.length : 0}
        currentBackgroundTaskCount={
          selectedRunId
            ? runBackgroundTasks.filter((t) => t.status === "running").length
            : 0
        }
        onSelectTab={(tab) => {
          void openTaskSurface(tab.workspacePath, tab.runId, tab.label);
        }}
        onCloseTab={(tabId) => {
          setOpenTabs((prev) => prev.filter((t) => t.id !== tabId));
          if (activeTabId === tabId) {
            setActiveTabId(null);
            setSelectedRunId(null);
            setTarget("");
            setGoal("");
            setPrompt("");
            setContextUsage(null);
            setSurface("welcome");
          }
        }}
        rightDrawerOpen={rightDrawerOpen}
        onToggleRightDrawer={() => {
          if (!rightDrawerOpen && surface !== "task") {
            setSurface("task");
          }
          setRightDrawerOpen((v) => !v);
        }}
        onOpenDrawerTab={(t) => {
          if (surface !== "task") {
            setSurface("task");
          }
          setRightDrawerOpen(true);
          setDrawerTab(t);
        }}
        onOpenPlugins={() => setSurface("arsenal")}
        onOpenSubagents={() => {
          if (surface !== "task") setSurface("task");
          setRightDrawerOpen(true);
          setDrawerTab("subagents");
          void listSubagents(selectedRunId).then(setSubagents).catch(() => {});
        }}
        onOpenBackgroundTasks={() => {
          if (surface !== "task") setSurface("task");
          setRightDrawerOpen(true);
          setDrawerTab("background_tasks");
        }}
        onStatusToast={pushToast}
        teamStatus={bootstrap.team_status}
        gatewayListen={bootstrap.gateway_status.listen}
        onOpenTeamModal={() => setTeamModalOpen(true)}
        updateDownloadProgress={
          updateDownloadProgress
            ? {
                version: updateDownloadProgress.version,
                percent: updateDownloadProgress.percent,
              }
            : null
        }
      />

      {/* Body: Left Rail + Rounded Inset Main Canvas */}
      <div className="flex-1 flex min-h-0 overflow-hidden pr-2 pb-2">
        <Sidebar
          collapsed={sidebarCollapsed}
          width={sidebarWidth}
          isResizing={resizingLeft}
          sidebarRef={sidebarAsideRef}
          onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
          spaceMode={spaceMode}
          onSwitchSpaceMode={setSpaceMode}
          onOpenTeamModal={() => setTeamModalOpen(true)}
          teamStatus={bootstrap.team_status}
          surface={surface}
          onSelectSurface={setSurface}
          onNewStandaloneTask={() => {
            setDrilledProjectPath(null);
            setSelectedWorkspace("");
            setSelectedRunId(null);
            setRuns([]);
            setGraph(null);
            setChatMessages([]);
            setContextUsage(null);
            setTarget("");
            setGoal("");
            setPrompt("");
            setSurface("welcome");
            setActiveTabId(null);
          }}
          onOpenGlobalSearch={() => setSearchOpen(true)}
          workspaces={bootstrap.workspaces}
          selectedWorkspace={selectedWorkspace}
          drilledProjectPath={drilledProjectPath}
          onExitProjectDrilldown={() => {
            setDrilledProjectPath(null);
          }}
          onSelectWorkspaceProject={(wsPath) => {
            setSelectedWorkspace(wsPath);
            setDrilledProjectPath(wsPath);
            setSurface("project");
            void refreshWorkspaceData(wsPath, null);
          }}
          onOpenCreateProjectModal={() => setCreateProjectOpen(true)}
          onQuickNewTaskInProject={(wsPath) => {
            setSelectedWorkspace(wsPath);
            setDrilledProjectPath(wsPath);
            setSelectedRunId(null);
            setGraph(null);
            setChatMessages([]);
            setContextUsage(null);
            setTarget("");
            setGoal("");
            setPrompt("");
            setActiveTabId(null);
            setSurface("project");
            void refreshWorkspaceData(wsPath, null);
            pushToast("已切换项目上下文，请输入新任务");
          }}
          onOpenProjectSettings={(wsPath) => {
            setSelectedWorkspace(wsPath);
            setDrilledProjectPath(wsPath);
            setProjectSettingsTab("basics");
            setProjectSettingsMemorySlug(null);
            setProjectSettingsOpen(true);
            void refreshWorkspaceData(wsPath, null);
          }}
          onRenameWorkspace={async (wsPath, displayName) => {
            await renameWorkspace(wsPath, displayName);
            await refreshBootstrap();
            pushToast(`项目已重命名为「${displayName}」`);
          }}
          onReorderWorkspaces={async (orderedPaths) => {
            const updated = await reorderWorkspaces(orderedPaths);
            setBootstrap((prev) =>
              prev ? { ...prev, workspaces: updated } : prev,
            );
          }}
          onDeleteWorkspace={async (wsPath, removeFiles) => {
            const updated = await deleteWorkspace(wsPath, removeFiles);
            await refreshBootstrap();
            if (drilledProjectPath === wsPath) {
              setDrilledProjectPath(null);
            }
            if (selectedWorkspace === wsPath) {
              setSelectedWorkspace(updated[0]?.path ?? "");
              setSurface("welcome");
            }
            pushToast(removeFiles ? "项目及隔离工作区已删除" : "项目已从列表移除");
          }}
          runs={runs}
          standaloneRuns={bootstrap.standalone_runs ?? []}
          runningRunIds={runningRunIds}
          selectedRunId={selectedRunId}
          onSelectRun={(runId) => {
            const matched = runs.find((r) => r.id === runId);
            void openTaskSurface(
              selectedWorkspace,
              runId,
              (matched?.title || matched?.goal || "").slice(0, 18),
              matched,
            );
          }}
          onSelectStandaloneRun={(wsPath, runId, label) => {
            const matched = bootstrap.standalone_runs?.find((s) => s.run.id === runId)?.run;
            void openTaskSurface(wsPath, runId, label, matched);
          }}
          onRenameRun={async (runId, title) => {
            if (!selectedWorkspace) return;
            const updated = await renameRun(selectedWorkspace, runId, title);
            setRuns(updated);
            pushToast(`任务已重命名为「${title}」`);
          }}
          onTogglePinRun={async (runId, pinned) => {
            if (!selectedWorkspace) return;
            const updated = await setRunPinned(selectedWorkspace, runId, pinned);
            setRuns(updated);
            pushToast(pinned ? "已置顶任务" : "已取消置顶");
          }}
          onDeleteRun={async (runId) => {
            if (!selectedWorkspace) return;
            const updated = await deleteRun(selectedWorkspace, runId);
            setRuns(updated);
            setOpenTabs((prev) => prev.filter((t) => t.runId !== runId));
            if (selectedRunId === runId) {
              setSelectedRunId(updated[0]?.id ?? null);
              setGraph(null);
              if (updated.length === 0) setSurface("welcome");
            }
            pushToast("任务已删除");
          }}
          onRenameStandaloneRun={async (wsPath, runId, title) => {
            if (!wsPath) return;
            const updated = await renameRun(wsPath, runId, title);
            const renamed = updated.find((r) => r.id === runId);
            setBootstrap((prev) => {
              if (!prev) return prev;
              const next = (prev.standalone_runs ?? []).map((it) =>
                it.run.id === runId
                  ? { ...it, run: renamed ?? { ...it.run, title } }
                  : it,
              );
              return { ...prev, standalone_runs: next };
            });
            setOpenTabs((prev) =>
              prev.map((t) =>
                t.runId === runId ? { ...t, label: title.slice(0, 18) } : t,
              ),
            );
            pushToast(`独立任务已重命名为「${title}」`);
          }}
          onTogglePinStandaloneRun={async (wsPath, runId, pinned) => {
            if (!wsPath) return;
            const updated = await setRunPinned(wsPath, runId, pinned);
            const updatedRun = updated.find((r) => r.id === runId);
            setBootstrap((prev) => {
              if (!prev) return prev;
              const next = (prev.standalone_runs ?? [])
                .map((it) =>
                  it.run.id === runId
                    ? { ...it, run: updatedRun ?? { ...it.run, pinned } }
                    : it,
                )
                .sort((a, b) => {
                  const pinDiff =
                    Number(Boolean(b.run.pinned)) - Number(Boolean(a.run.pinned));
                  if (pinDiff !== 0) return pinDiff;
                  return (b.run.created_at || "").localeCompare(
                    a.run.created_at || "",
                  );
                });
              return { ...prev, standalone_runs: next };
            });
            pushToast(pinned ? "已置顶独立任务" : "已取消置顶");
          }}
          onDeleteStandaloneRun={async (wsPath, runId) => {
            if (!wsPath) return;
            await deleteRun(wsPath, runId);
            setBootstrap((prev) => {
              if (!prev) return prev;
              return {
                ...prev,
                standalone_runs: (prev.standalone_runs ?? []).filter(
                  (it) => it.run.id !== runId,
                ),
              };
            });
            setOpenTabs((prev) => prev.filter((t) => t.runId !== runId));
            if (selectedRunId === runId) {
              setSelectedRunId(null);
              setGraph(null);
              setChatMessages([]);
              setSurface("welcome");
            }
            pushToast("独立任务已删除");
          }}
          onReorderRuns={async (orderedIds) => {
            if (!selectedWorkspace) return;
            const updated = await reorderRuns(selectedWorkspace, orderedIds);
            setRuns(updated);
          }}
          gatewayStatus={bootstrap.gateway_status}
          runtimeMode={bootstrap.runtime_mode}
        />

        {/* Resizable Splitter Handle for Left Sidebar */}
        {!sidebarCollapsed && (
          <div
            role="separator"
            aria-orientation="vertical"
            title="拖拽调整左侧边栏宽度（双击恢复默认）"
            onPointerDown={startLeftSidebarResize}
            onDoubleClick={() => setSidebarWidth(260)}
            className="w-2 -mx-0.5 shrink-0 cursor-col-resize relative z-30 group flex items-center justify-center select-none touch-none"
          >
            <div
              className={`w-[2px] h-[calc(100%-24px)] rounded-full transition-colors ${
                resizingLeft
                  ? "bg-sky-400"
                  : "bg-transparent group-hover:bg-[var(--border-strong)]"
              }`}
            />
          </div>
        )}

        {/* Inset Rounded Main Canvas (#171717) */}
        <main className="flex-1 min-w-0 min-h-0 rounded-2xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] overflow-hidden relative flex flex-col">
          {surface === "welcome" && (
            <WelcomeView
              greeting={localGreeting()}
              hasHistoryRun={Boolean(runs[0])}
              onSelectSoloSwarmCard={() => {
                setExecutionMode("solo");
                setPrompt("/sqli-three-gate Run deterministic baseline vs attack diff");
              }}
              onOpenArsenalCard={() => setSurface("arsenal")}
              onResumeHistoryCard={() => {
                if (runs[0]) {
                  void openTaskSurface(
                    selectedWorkspace,
                    runs[0].id,
                    (runs[0].title || runs[0].goal).slice(0, 18),
                  );
                  setRightDrawerOpen(true);
                  setDrawerTab("overview");
                } else {
                  setSurface("project");
                }
              }}
              composerElement={composerElement}
            />
          )}

          {surface === "project" && (
            <ProjectOverview
              workspace={activeWsObj}
              runs={runs}
              workspaceFiles={workspaceFiles}
              checkpoint={checkpoint}
              skillsCount={bootstrap.total_skills_count}
              mcpCount={bootstrap.mcp_servers.length}
              metaRefreshNonce={projectMetaNonce}
              onSelectRun={(runId) => {
                void openTaskSurface(
                  selectedWorkspace,
                  runId,
                  runs.find((r) => r.id === runId)?.goal.slice(0, 18),
                );
              }}
              onOpenProjectGraph={() => {
                if (runs[0]) {
                  void openTaskSurface(
                    selectedWorkspace,
                    runs[0].id,
                    runs[0].goal.slice(0, 18),
                  );
                } else {
                  setSurface("task");
                }
                setRightDrawerOpen(true);
                setDrawerTab("graph");
              }}
              onOpenProjectSettings={(tab = "basics", memorySlug = null) => {
                setProjectSettingsTab(tab);
                setProjectSettingsMemorySlug(memorySlug);
                setProjectSettingsOpen(true);
              }}
              onRefreshWorkspaceFiles={() =>
                selectedWorkspace
                  ? listWorkspaceFiles(selectedWorkspace).then(setWorkspaceFiles)
                  : Promise.resolve()
              }
              onStatusToast={pushToast}
              composerElement={composerElement}
            />
          )}

          {surface === "task" && (
            <TaskWorkbenchView
              workspacePath={selectedWorkspace}
              runId={selectedRunId}
              selectedHostEnv={selectedHostEnv}
              workspaceFiles={workspaceFiles}
              graph={graph}
              chatMessages={displayedChatMessages}
              running={running}
              logs={logs}
              terminalOutput={terminalOutput}
              taskStreamEvents={taskStreamEvents}
              contextUsage={contextUsage}
              compactingContext={compactingContext}
              onCompactContext={handleCompactContext}
              externalAgents={bootstrap.external_agents}
              subagents={subagents}
              onRefreshSubagents={() => {
                void listSubagents(selectedRunId).then(setSubagents).catch(() => {});
              }}
              backgroundTasks={runBackgroundTasks.map<BackgroundTaskItem>((t) => ({
                id: t.id,
                runId: t.run_id,
                title: t.title,
                target: t.command,
                workspacePath: t.workspace_path || selectedWorkspace,
                kind: t.kind,
                command: t.command,
                status:
                  t.status === "running"
                    ? "running"
                    : t.status === "stopping"
                      ? "stopping"
                      : t.status === "unknown"
                        ? "unknown"
                        : t.status === "stopped"
                          ? "aborted"
                          : t.status === "failed"
                            ? "error"
                            : "completed",
                createdAt: t.started_at
                  ? new Date(t.started_at * 1000).toISOString()
                  : undefined,
                preview: t.output_preview || undefined,
                logPath: t.log_path ?? null,
                exitCode: t.exit_code ?? null,
                lastConfirmedAt: t.last_confirmed_at ?? null,
                terminationReason: t.termination_reason ?? null,
                elapsedMs: t.elapsed_ms,
              }))}
              onRefreshBackgroundTasks={() => {
                if (selectedRunId) {
                  void listRunBackgroundTasks(selectedRunId)
                    .then(setRunBackgroundTasks)
                    .catch(() => {});
                }
              }}
              onOpenBackgroundTask={(item) => {
                if (item.logPath) {
                  void openLocalPath(item.logPath).catch((e) =>
                    pushToast(`打开日志失败: ${String(e)}`),
                  );
                }
              }}
              onCancelBackgroundTask={(taskId) => {
                void cancelBackgroundTask(taskId)
                  .then(() => {
                    pushToast(`已请求停止后台任务 ${taskId}（等待进程退出回执）`);
                    if (selectedRunId) {
                      void listRunBackgroundTasks(selectedRunId)
                        .then(setRunBackgroundTasks)
                        .catch(() => {});
                    }
                  })
                  .catch((e) => pushToast(`停止后台任务失败: ${String(e)}`));
              }}
              sessionCapabilities={sessionCapabilities}
              executionSteps={executionSteps}
              drawerOpen={rightDrawerOpen}
              drawerWidth={rightDrawerWidth}
              onDrawerWidthChange={setRightDrawerWidth}
              onResetDrawerWidth={() => setRightDrawerWidth(440)}
              drawerTab={drawerTab}
              onSelectDrawerTab={setDrawerTab}
              onOpenDrawerTab={(t) => {
                setRightDrawerOpen(true);
                setDrawerTab(t);
              }}
              teamStatus={bootstrap.team_status}
              operatorName={operatorName}
              onRefreshGraph={refreshActiveGraph}
              onRefreshFiles={() =>
                selectedWorkspace
                  ? listWorkspaceFiles(selectedWorkspace).then(setWorkspaceFiles)
                  : Promise.resolve()
              }
              onOpenFolder={(p) =>
                void openLocalPath(p).catch((e) =>
                  pushToast(`打开目录失败: ${String(e)}`),
                )
              }
              onStatusToast={pushToast}
              composerElement={composerElement}
            />
          )}

          {surface === "hosts" && <HostsView onStatusToast={pushToast} />}

          {surface === "kb" && (
            <KnowledgeBaseView
              gatewayListen={bootstrap.gateway_status.listen}
              onStatusToast={pushToast}
            />
          )}

          {surface === "arsenal" && (
            <ArsenalView
              workspacePath={selectedWorkspace}
              selectedRunId={selectedRunId}
              skills={bootstrap.skills}
              totalSkillsCount={bootstrap.total_skills_count}
              skillLibraryState={bootstrap.skill_library_state}
              securityTools={bootstrap.security_tools}
              missingSkills={bootstrap.missing_skills}
              weaponsScripts={bootstrap.weapons_scripts}
              mcpServers={bootstrap.mcp_servers}
              externalAgents={bootstrap.external_agents}
              providers={bootstrap.providers}
              routingGroups={bootstrap.routing_groups}
              gatewayListen={bootstrap.gateway_status.listen}
              egressLocked={bootstrap.gateway_status.egress_locked}
              initialTab={arsenalInitialTab}
              onUpdateExternalAgents={(agents) =>
                setBootstrap((prev) =>
                  prev ? { ...prev, external_agents: agents } : prev,
                )
              }
              onRefreshBootstrap={refreshBootstrap}
              onInsertPrompt={(text) => {
                setPrompt((prev) => `${text}${prev}`);
                setSurface("welcome");
              }}
              onStatusToast={pushToast}
            />
          )}

          {surface === "settings" && (
            <SettingsView
              bootstrap={bootstrap}
              onRefreshBootstrap={refreshBootstrap}
              onThemeChange={applyTheme}
              onSelectComposerModel={(label, group) => {
                setSelectedModelLabel(label);
                if (group) setSelectedGroup(group);
              }}
              updateDownloadProgress={updateDownloadProgress}
              onStatusToast={pushToast}
            />
          )}

          {/* Subtle Bottom Toast */}
          {toast && (
            <div className="fixed bottom-5 right-6 z-50 px-4 py-2 rounded-xl bg-[var(--bg-popover)] border border-[var(--border-strong)] shadow-2xl text-xs text-[var(--text-primary)]">
              {toast}
            </div>
          )}
        </main>
      </div>

      {/* Ctrl+K Search Palette */}
      <GlobalSearchModal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        workspaces={bootstrap.workspaces}
        runs={runs}
        nodes={graph?.nodes ?? []}
        skills={bootstrap.skills}
        onSelectWorkspace={(wsPath) => {
          setSelectedWorkspace(wsPath);
          setDrilledProjectPath(wsPath);
          setSurface("project");
          void refreshWorkspaceData(wsPath, null);
        }}
        onSelectRun={(runId) => {
          void openTaskSurface(selectedWorkspace, runId);
        }}
        onInsertSkill={(skillName) => {
          setPrompt(`/${skillName} `);
          setSurface("welcome");
        }}
      />

      {/* Create Project Modal (v0.4) */}
      <CreateProjectModal
        open={createProjectOpen}
        hostEnvironments={bootstrap.host_environments}
        defaultHostId={selectedHostEnv}
        onClose={() => setCreateProjectOpen(false)}
        onCreate={async ({ displayName, sourceDir, defaultHost }) => {
          const created = await createWorkspace(displayName, {
            displayName,
            sourceDir,
            defaultHost,
          });
          await refreshBootstrap();
          setSelectedWorkspace(created.path);
          setDrilledProjectPath(created.path);
          setSurface("project");
          void refreshWorkspaceData(created.path, null);
          pushToast(`已创建项目: ${created.display_name || created.slug}`);
        }}
      />

      {/* ClawsGO Project Settings Modal (Basics / Persona & .agent / Memory / Capabilities) */}
      <ProjectSettingsModal
        open={projectSettingsOpen}
        initialTab={projectSettingsTab}
        initialMemorySlug={projectSettingsMemorySlug}
        workspace={activeWsObj}
        operatorName={operatorName}
        hostEnvironments={bootstrap.host_environments}
        skills={bootstrap.skills}
        mcpServers={bootstrap.mcp_servers}
        externalAgents={bootstrap.external_agents}
        gatewayListen={bootstrap.gateway_status.listen}
        onClose={() => setProjectSettingsOpen(false)}
        onRefreshBootstrap={refreshBootstrap}
        onProjectUpdated={async () => {
          setProjectMetaNonce((n) => n + 1);
          if (selectedWorkspace) {
            await listWorkspaceFiles(selectedWorkspace)
              .then(setWorkspaceFiles)
              .catch(() => {});
          }
        }}
        onJumpToArsenal={(aTab) => {
          setArsenalInitialTab(aTab);
          setSurface("arsenal");
        }}
        onStatusToast={pushToast}
      />

      {/* LAN Team Collaboration Modal */}
      <TeamRoomModal
        open={teamModalOpen}
        onClose={() => setTeamModalOpen(false)}
        workspacePath={selectedWorkspace}
        gatewayListen={bootstrap.gateway_status.listen}
        teamStatus={bootstrap.team_status}
        operatorName={operatorName}
        onChangeOperatorName={setOperatorName}
        onTeamStatusChanged={(st) =>
          setBootstrap((prev) => (prev ? { ...prev, team_status: st } : prev))
        }
        onStatusToast={pushToast}
      />
    </div>
  );
}

export default App;
