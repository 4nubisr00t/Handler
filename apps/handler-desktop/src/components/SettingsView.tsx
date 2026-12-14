import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Cloud,
  Cpu,
  Edit3,
  Info,
  KeyRound,
  Laptop,
  Lock,
  Palette,
  Plus,
  RefreshCw,
  Scale,
  Search,
  Server,
  ShieldCheck,
  Sliders,
  Trash2,
  X,
} from "lucide-react";
import {
  deleteJudgeEntry,
  deleteProvider,
  deleteRoutingGroup,
  deleteSecretKey,
  detectWindowsShells,
  fetchProviderModels,
  getHostPoolConfig,
  memoryGetEmbeddingConfig,
  memoryUpdateEmbeddingConfig,
  openLocalPath,
  pickLocalDirectory,
  previewPrivacyMasking,
  probeGatewayPort,
  reorderJudgeChain,
  runPreflight,
  saveSecretKey,
  setWindowsShell,
  testJudgeEntry,
  toggleEgressLock,
  toggleJudgeChainEntry,
  toggleRuntimeMode,
  updateGeneralSettings,
  updateGroupStrategy,
  updateJevConfig,
  updatePrivacyConfig,
  upsertJudgeEntry,
  upsertProvider,
  upsertRoutingGroup,
} from "../api/bridge";
import { AboutView } from "./AboutView";
import { CapsuleSelect } from "./CapsuleSelect";
import { CapsuleSwitch } from "./CapsuleSwitch";
import type {
  DesktopBootstrapState,
  EmbeddingConfig,
  FetchProviderModelsResult,
  GeneralSettingsDto,
  GroupTelemetry,
  HostPoolConfigDto,
  JudgeChainItemDto,
  JudgeConnectivityResultDto,
  WindowsShellAvailability,
  PortProbeResult,
  PreflightReport,
  PrivacyConfigDto,
  PrivacyPreviewDto,
  ProviderSummaryDto,
  RoutingGroupMemberInput,
  RunMode,
  SettingsTab,
  ThemeMode,
  UpdateDownloadProgressEvent,
  UpdateJevConfigRequest,
  UpsertJudgeEntryRequest,
  UpsertRoutingGroupRequest,
} from "../types/handler";

interface SettingsViewProps {
  bootstrap: DesktopBootstrapState;
  onRefreshBootstrap: () => Promise<void>;
  onThemeChange: (theme: ThemeMode, density: "comfortable" | "compact") => void;
  onSelectComposerModel?: (label: string, group?: string) => void;
  updateDownloadProgress?: UpdateDownloadProgressEvent | null;
  onStatusToast: (msg: string) => void;
}

const STRATEGIES = [
  { id: "delegent_tiered", label: "delegent_tiered", hint: "指挥官+执行兵分层路由 (Delegent)" },
  { id: "quota_first", label: "quota_first", hint: "优先剩余配额最多" },
  { id: "speed_first", label: "speed_first", hint: "优先 P95 延迟最低" },
  { id: "drain_then_switch", label: "drain_then_switch", hint: "耗尽后切换" },
  { id: "specialty_match", label: "specialty_match", hint: "专长标签匹配" },
  { id: "fallback", label: "fallback", hint: "顺序容灾降级" },
];

const BUILTIN_ROUTE_GROUPS = new Set(["legion", "judge", "local"]);

const PROVIDER_PRESETS = [
  {
    id: "strata_local",
    display_name: "本地 Strata",
    base_url: "http://127.0.0.1:8081/v1",
    is_local: true,
    protocol: "openai_compat",
    models: ["qwen3.8-flash-next-gyro-m", "coder-q1"],
  },
  {
    id: "deepseek",
    display_name: "DeepSeek",
    base_url: "https://api.deepseek.com/v1",
    is_local: false,
    protocol: "openai_compat",
    models: ["deepseek-chat", "deepseek-reasoner"],
  },
  {
    id: "openai_compat",
    display_name: "OpenAI 兼容",
    base_url: "https://api.openai.com/v1",
    is_local: false,
    protocol: "openai_compat",
    models: ["gpt-4.1", "o4-mini"],
  },
  {
    id: "ollama_local",
    display_name: "Ollama 本地",
    base_url: "http://127.0.0.1:11434/v1",
    is_local: true,
    protocol: "openai_compat",
    models: [],
  },
];

export const SettingsView: React.FC<SettingsViewProps> = ({
  bootstrap,
  onRefreshBootstrap,
  onThemeChange,
  onSelectComposerModel,
  updateDownloadProgress = null,
  onStatusToast,
}) => {
  const [tab, setTab] = useState<SettingsTab>("general");
  const [modelSubTab, setModelSubTab] = useState<"providers" | "jev" | "routing">(
    "providers",
  );
  const [settings, setSettings] = useState<GeneralSettingsDto>(
    bootstrap.general_settings,
  );
  const [portProbe, setPortProbe] = useState<PortProbeResult | null>(null);

  // Provider Manager State
  const providers = bootstrap.providers ?? [];
  const [selectedProviderId, setSelectedProviderId] = useState<string>(
    providers[0]?.id ?? "",
  );
  const [creatingNew, setCreatingNew] = useState(false);
  const [editId, setEditId] = useState(providers[0]?.id ?? "custom_provider");
  const [editName, setEditName] = useState(providers[0]?.display_name ?? "");
  const [editUrl, setEditUrl] = useState(providers[0]?.base_url ?? "");
  const [editProtocol, setEditProtocol] = useState(
    providers[0]?.protocol ?? "openai_compat",
  );
  const [editIsLocal, setEditIsLocal] = useState(
    providers[0]?.is_local ?? true,
  );
  const [editApiKey, setEditApiKey] = useState("");
  const [editModels, setEditModels] = useState<string[]>(
    providers[0]?.models ?? [],
  );
  const [newModelInput, setNewModelInput] = useState("");
  const [modelSearch, setModelSearch] = useState("");
  const [fetchResult, setFetchResult] =
    useState<FetchProviderModelsResult | null>(null);
  const [fetchingModels, setFetchingModels] = useState(false);

  // JEV Judge State
  const [jevForm, setJevForm] = useState<UpdateJevConfigRequest>({
    online_jev_enabled: bootstrap.jev_config.online_jev_enabled,
    hard_gate_first: bootstrap.jev_config.hard_gate_first,
    double_sign_high_severity: bootstrap.jev_config.double_sign_high_severity,
    high_severity_score_threshold:
      bootstrap.jev_config.high_severity_score_threshold,
    confirm_threshold: bootstrap.jev_config.confirm_threshold,
    verify_threshold: bootstrap.jev_config.verify_threshold,
    api_url: bootstrap.jev_config.api_url,
    model: bootstrap.jev_config.model,
    api_key: "",
    api_key_ref: bootstrap.jev_config.api_key_ref,
    general_llm_group: bootstrap.jev_config.general_llm_group,
    general_llm_cross_vote: bootstrap.jev_config.general_llm_cross_vote,
    local_judge_base_url: bootstrap.jev_config.local_judge_base_url,
    local_judge_model: bootstrap.jev_config.local_judge_model,
    local_judge_protocol: bootstrap.jev_config.local_judge_protocol,
  });

  // Routing / Privacy / Secret State
  const [secretName, setSecretName] = useState("deepseek_key");
  const [secretVal, setSecretVal] = useState("");
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [privacySample, setPrivacySample] = useState(
    "Authorization: Bearer sk-secret-123\nCookie: SESSION=abc\nTarget: http://10.10.10.8:8080/admin",
  );
  const [privacyResult, setPrivacyResult] = useState<PrivacyPreviewDto | null>(
    null,
  );
  const [privacySandboxOpen, setPrivacySandboxOpen] = useState(false);
  const [windowsShells, setWindowsShells] = useState<WindowsShellAvailability[]>([]);
  const [hostPoolCfg, setHostPoolCfg] = useState<HostPoolConfigDto>({
    windows_shell: "power_shell",
    wsl_as_host_enabled: true,
    local_hostname: "localhost",
  });
  const [embeddingCfg, setEmbeddingCfg] = useState<EmbeddingConfig>({
    enabled: false,
    base_url: "",
    api_key: "",
    model: "text-embedding-3-small",
  });

  useEffect(() => {
    void Promise.all([detectWindowsShells(), getHostPoolConfig(), memoryGetEmbeddingConfig()])
      .then(([shells, cfg, emb]) => {
        setWindowsShells(shells);
        setHostPoolCfg(cfg);
        setEmbeddingCfg(emb);
      })
      .catch(() => {});
  }, []);
  const [privacyCfg, setPrivacyCfg] = useState<PrivacyConfigDto>(
    bootstrap.privacy_config ?? {
      enabled: bootstrap.gateway_status.privacy_masking,
      mask_private_ips: true,
      mask_cookies: true,
      mask_auth_tokens: true,
      mask_private_keys: true,
      mask_internal_domains: true,
      custom_mask_domains: [],
      custom_mask_terms: [],
    },
  );
  const [newMaskDomain, setNewMaskDomain] = useState("");
  const [newMaskTerm, setNewMaskTerm] = useState("");

  // Routing Group Editor State
  const [editingGroup, setEditingGroup] = useState<UpsertRoutingGroupRequest | null>(
    null,
  );
  const [editingGroupOriginalName, setEditingGroupOriginalName] = useState<string | null>(
    null,
  );
  const [memberSpecsInput, setMemberSpecsInput] = useState<Record<number, string>>({});
  const [newMemberKind, setNewMemberKind] = useState<"native_llm" | "cli_agent">(
    "native_llm",
  );
  const [newMemberProvider, setNewMemberProvider] = useState(
    providers[0]?.id ?? "strata_local",
  );
  const [newMemberModel, setNewMemberModel] = useState(
    providers[0]?.models[0] ?? "qwen3.8-flash-next-gyro-m",
  );
  const [newMemberAdapter, setNewMemberAdapter] = useState("claude_code");
  const [newMemberSpecialties, setNewMemberSpecialties] = useState("web");
  const [newMemberQuota, setNewMemberQuota] = useState("");

  // Phase 14 Unified JEV Card State
  const [judgeTestResults, setJudgeTestResults] = useState<
    Record<string, JudgeConnectivityResultDto>
  >({});
  const [testingJudgeName, setTestingJudgeName] = useState<string | null>(null);
  const [editingJudge, setEditingJudge] =
    useState<UpsertJudgeEntryRequest | null>(null);
  const [savingJudge, setSavingJudge] = useState(false);

  const openNewJudgeModal = (
    kind: "type_safe_jev" | "general_llm" | "local",
    reuseProvider?: ProviderSummaryDto,
  ) => {
    if (reuseProvider) {
      setEditingJudge({
        name: `judge_${reuseProvider.id}`,
        kind: reuseProvider.is_local ? "local" : "general_llm",
        enabled: true,
        api_url: reuseProvider.base_url,
        model: reuseProvider.models[0] ?? "default-model",
        api_key: "",
        api_key_ref: reuseProvider.api_key_ref,
        routing_group: bootstrap.routing_groups[0]?.name ?? "offline_solo",
        max_output_tokens: 16384,
        cross_vote: false,
        protocol: reuseProvider.protocol || "openai_compat",
      });
      return;
    }
    setEditingJudge({
      name:
        kind === "type_safe_jev"
          ? `typesafe_jev_${Date.now().toString().slice(-3)}`
          : kind === "general_llm"
            ? `general_arbiter_${Date.now().toString().slice(-3)}`
            : `local_judge_${Date.now().toString().slice(-3)}`,
      kind,
      enabled: true,
      api_url:
        kind === "type_safe_jev"
          ? "https://jevtypesafeai.com/api/v1/decide"
          : kind === "local"
            ? "http://127.0.0.1:8081/v1"
            : "",
      model:
        kind === "type_safe_jev"
          ? "jev-latest"
          : kind === "local"
            ? "qwen3.8-flash-next-gyro-m"
            : "",
      api_key: "",
      api_key_ref: kind === "type_safe_jev" ? "secret://typesafe_api_key" : "",
      routing_group:
        kind === "general_llm"
          ? (bootstrap.routing_groups[0]?.name ?? "group/ultra-judge")
          : "",
      max_output_tokens: kind === "type_safe_jev" ? 1024 : 16384,
      cross_vote: false,
      protocol: kind === "type_safe_jev" ? "typesafe_jev" : "openai_compat",
    });
  };

  const openEditJudgeCard = (item: JudgeChainItemDto) => {
    const k =
      item.kind === "general_llm" || item.kind === "local"
        ? item.kind
        : "type_safe_jev";
    setEditingJudge({
      name: item.name,
      kind: k,
      enabled: item.enabled,
      api_url: item.api_url ?? "",
      model: item.model ?? "",
      api_key: "",
      api_key_ref: item.api_key_ref ?? "",
      routing_group: item.routing_group ?? "",
      max_output_tokens: item.max_output_tokens || 8192,
      cross_vote: item.cross_vote,
      protocol: item.protocol || "openai_compat",
    });
  };

  const handleSaveJudgeCard = async () => {
    if (!editingJudge || !editingJudge.name.trim()) return;
    setSavingJudge(true);
    try {
      await upsertJudgeEntry(editingJudge);
      setEditingJudge(null);
      await onRefreshBootstrap();
      onStatusToast(`已保存裁决节点: ${editingJudge.name}`);
    } catch (e) {
      onStatusToast(`保存裁决节点失败: ${String(e)}`);
    } finally {
      setSavingJudge(false);
    }
  };

  const handleMoveJudgePriority = async (index: number, delta: -1 | 1) => {
    const chain = [...bootstrap.judge_chain];
    const target = index + delta;
    if (target < 0 || target >= chain.length) return;
    const [moved] = chain.splice(index, 1);
    chain.splice(target, 0, moved);
    try {
      await reorderJudgeChain(chain.map((c) => c.name));
      await onRefreshBootstrap();
      onStatusToast("裁决链降级优先级已更新");
    } catch (e) {
      onStatusToast(`调整顺序失败: ${String(e)}`);
    }
  };

  const handleTestJudge = async (name: string) => {
    setTestingJudgeName(name);
    try {
      const res = await testJudgeEntry(name);
      setJudgeTestResults((prev) => ({ ...prev, [name]: res }));
      onStatusToast(
        res.reachable
          ? `✅ ${name} 连通正常 (${res.latency_ms}ms)`
          : `⚠ ${name} 未连通，已完成本地 HardGate 模拟校验`,
      );
    } catch (e) {
      onStatusToast(`测试失败: ${String(e)}`);
    } finally {
      setTestingJudgeName(null);
    }
  };

  const loadProviderIntoEditor = (p: ProviderSummaryDto) => {
    setCreatingNew(false);
    setSelectedProviderId(p.id);
    setEditId(p.id);
    setEditName(p.display_name);
    setEditUrl(p.base_url);
    setEditProtocol(p.protocol || "openai_compat");
    setEditIsLocal(p.is_local);
    setEditApiKey("");
    setEditModels(p.models ?? []);
    setFetchResult(null);
  };

  const startNewProvider = (preset?: (typeof PROVIDER_PRESETS)[number]) => {
    setCreatingNew(true);
    setSelectedProviderId("");
    setEditId(preset?.id ?? `provider_${Date.now().toString().slice(-4)}`);
    setEditName(preset?.display_name ?? "自定义供应商");
    setEditUrl(preset?.base_url ?? "https://api.openai.com/v1");
    setEditProtocol(preset?.protocol ?? "openai_compat");
    setEditIsLocal(preset?.is_local ?? false);
    setEditApiKey("");
    setEditModels(preset?.models ?? []);
    setFetchResult(null);
  };

  const handleSaveProvider = async () => {
    if (!editId.trim() || !editUrl.trim()) {
      onStatusToast("供应商 ID 与 Base URL 不能为空");
      return;
    }
    try {
      await upsertProvider({
        id: editId.trim(),
        display_name: editName.trim() || editId.trim(),
        base_url: editUrl.trim(),
        protocol: editProtocol,
        is_local: editIsLocal,
        api_key: editApiKey.trim() || null,
        api_key_ref: null,
        models: editModels,
      });
      setCreatingNew(false);
      setSelectedProviderId(editId.trim());
      setEditApiKey("");
      await onRefreshBootstrap();
      onStatusToast(`已保存模型供应商「${editName.trim() || editId.trim()}」`);
    } catch (e) {
      onStatusToast(`保存供应商失败: ${String(e)}`);
    }
  };

  const handleDeleteProvider = async () => {
    if (!selectedProviderId) return;
    try {
      const updated = await deleteProvider(selectedProviderId);
      await onRefreshBootstrap();
      if (updated[0]) {
        loadProviderIntoEditor(updated[0]);
      } else {
        startNewProvider();
      }
      onStatusToast(`已删除供应商: ${selectedProviderId}`);
    } catch (e) {
      onStatusToast(`删除失败: ${String(e)}`);
    }
  };

  const handleFetchModels = async () => {
    const id = editId.trim();
    if (!id) return;
    setFetchingModels(true);
    try {
      if (creatingNew) {
        await upsertProvider({
          id,
          display_name: editName.trim() || id,
          base_url: editUrl.trim(),
          protocol: editProtocol,
          is_local: editIsLocal,
          api_key: editApiKey.trim() || null,
          api_key_ref: null,
          models: editModels,
        });
        setCreatingNew(false);
        setSelectedProviderId(id);
      }
      const res = await fetchProviderModels(id);
      setFetchResult(res);
      setEditModels(res.models);
      await onRefreshBootstrap();
      onStatusToast(
        res.reachable
          ? `发现 ${res.models.length} 个模型 (${res.latency_ms}ms)`
          : `探测未连通: ${res.error || "unreachable"}`,
      );
    } catch (e) {
      onStatusToast(`拉取模型列表失败: ${String(e)}`);
    } finally {
      setFetchingModels(false);
    }
  };

  const filteredModels = useMemo(() => {
    const q = modelSearch.trim().toLowerCase();
    if (!q) return editModels;
    return editModels.filter((m) => m.toLowerCase().includes(q));
  }, [editModels, modelSearch]);

  const handleSaveJev = async () => {
    try {
      const saved = await updateJevConfig(jevForm);
      setJevForm((prev) => ({
        ...prev,
        api_key: "",
        api_key_ref: saved.api_key_ref,
      }));
      await onRefreshBootstrap();
      onStatusToast(`JEV 与裁判链配置已持久化（主模型: ${saved.model}）`);
    } catch (e) {
      onStatusToast(`保存 JEV 配置失败: ${String(e)}`);
    }
  };

  const handleSaveGeneral = async (next: GeneralSettingsDto) => {
    const saved = await updateGeneralSettings(next);
    setSettings(saved);
    onThemeChange(saved.theme, saved.density);
    onStatusToast("通用设置已更新");
  };

  const handleProbe = async () => {
    const res = await probeGatewayPort(settings.gateway_port);
    setPortProbe(res);
  };

  const handleModeSwitch = async (mode: RunMode) => {
    await toggleRuntimeMode(mode);
    await onRefreshBootstrap();
    onStatusToast(`运行模式已切换至 ${mode}`);
  };

  const handleSaveSecret = async () => {
    if (!secretName.trim() || !secretVal.trim()) return;
    try {
      const backend = await saveSecretKey(secretName.trim(), secretVal.trim());
      setSecretVal("");
      await onRefreshBootstrap();
      onStatusToast(`已将 secret://${secretName.trim()} 加密存入 ${backend}`);
    } catch (e) {
      onStatusToast(`保存密钥失败: ${String(e)}`);
    }
  };

  const handleDeleteSecret = async (name: string) => {
    try {
      await deleteSecretKey(name);
      await onRefreshBootstrap();
      onStatusToast(`已从保险库移除 secret://${name}`);
    } catch (e) {
      onStatusToast(`删除密钥失败: ${String(e)}`);
    }
  };

  const openNewRoutingGroup = () => {
    const firstProv = providers[0];
    setEditingGroupOriginalName(null);
    setMemberSpecsInput({});
    setEditingGroup({
      name: `group_${Date.now().toString().slice(-3)}`,
      strategy: "quota_first",
      members: firstProv
        ? [
            {
              kind: "native_llm",
              provider: firstProv.id,
              model: firstProv.models[0] ?? "default-model",
              max_ctx: 131072,
              max_output_tokens: 8192,
              specialties: [],
              quota_limit: null,
              role: "general",
              weight: 100,
              enabled: true,
            },
          ]
        : [],
    });
  };

  const openEditRoutingGroup = (grp: GroupTelemetry) => {
    if (editingGroup && editingGroupOriginalName === grp.name) {
      setEditingGroup(null);
      setEditingGroupOriginalName(null);
      setMemberSpecsInput({});
      return;
    }
    const members: RoutingGroupMemberInput[] = grp.members.map((m) => ({
      kind: m.kind === "cli_agent" ? "cli_agent" : "native_llm",
      id: m.id,
      provider: m.provider,
      model: m.model,
      max_ctx: 131072,
      max_output_tokens: 8192,
      adapter: m.kind === "cli_agent" ? m.model || m.id : null,
      exec_env: m.kind === "cli_agent" ? m.provider || "host" : null,
      specialties: m.specialties,
      quota_limit: m.quota_limit ?? null,
      role: m.role ?? "general",
      weight: m.weight ?? 100,
      enabled: m.enabled ?? true,
    }));
    const specsMap: Record<number, string> = {};
    members.forEach((m, i) => {
      specsMap[i] = m.specialties.join(", ");
    });
    setMemberSpecsInput(specsMap);
    setEditingGroupOriginalName(grp.name);
    setEditingGroup({
      name: grp.name,
      strategy: grp.strategy,
      members,
    });
  };

  const handleAddMemberToDraft = () => {
    if (!editingGroup) return;
    const specs = newMemberSpecialties
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const quotaNum = newMemberQuota.trim() ? Number(newMemberQuota.trim()) : null;
    const entry: RoutingGroupMemberInput =
      newMemberKind === "native_llm"
        ? {
            kind: "native_llm",
            provider: newMemberProvider.trim(),
            model: newMemberModel.trim(),
            max_ctx: 131072,
            max_output_tokens: 8192,
            specialties: specs,
            quota_limit: quotaNum && quotaNum > 0 ? quotaNum : null,
            role: editingGroup.strategy === "delegent_tiered" ? "soldier" : "general",
            weight: 100,
            enabled: true,
          }
        : {
            kind: "cli_agent",
            provider: newMemberAdapter === "cyberstrike" ? "wsl_kali" : "host",
            model: "",
            max_ctx: 131072,
            max_output_tokens: 4096,
            adapter: newMemberAdapter,
            exec_env: newMemberAdapter === "cyberstrike" ? "wsl_kali" : "host",
            specialties: specs,
            quota_limit: quotaNum && quotaNum > 0 ? quotaNum : null,
            role: editingGroup.strategy === "delegent_tiered" ? "soldier" : "general",
            weight: 100,
            enabled: true,
          };
    const nextIdx = editingGroup.members.length;
    setMemberSpecsInput((prev) => ({
      ...prev,
      [nextIdx]: entry.specialties.join(", "),
    }));
    setEditingGroup({
      ...editingGroup,
      members: [...editingGroup.members, entry],
    });
  };

  const updateDraftMember = (
    idx: number,
    patch: Partial<RoutingGroupMemberInput>,
  ) => {
    setEditingGroup((prev) => {
      if (!prev) return prev;
      const nextMembers = prev.members.map((m, i) =>
        i === idx ? { ...m, ...patch } : m,
      );
      return { ...prev, members: nextMembers };
    });
  };

  const removeDraftMember = (idx: number) => {
    setEditingGroup((prev) => {
      if (!prev) return prev;
      const nextMembers = prev.members.filter((_, i) => i !== idx);
      const nextSpecs: Record<number, string> = {};
      nextMembers.forEach((m, i) => {
        const oldIdx = i < idx ? i : i + 1;
        nextSpecs[i] = memberSpecsInput[oldIdx] ?? m.specialties.join(", ");
      });
      setMemberSpecsInput(nextSpecs);
      return { ...prev, members: nextMembers };
    });
  };

  const handleSaveRoutingGroup = async () => {
    if (!editingGroup || !editingGroup.name.trim()) return;
    if (editingGroup.members.length === 0) {
      onStatusToast("路由组至少需要包含 1 个成员");
      return;
    }
    const nextName = editingGroup.name.trim();
    const prevName = editingGroupOriginalName;
    try {
      await upsertRoutingGroup({ ...editingGroup, name: nextName });
      if (prevName && prevName !== nextName) {
        await deleteRoutingGroup(prevName).catch(() => {});
      }
      setEditingGroup(null);
      setEditingGroupOriginalName(null);
      setMemberSpecsInput({});
      await onRefreshBootstrap();
      onStatusToast(`路由组 ${nextName} 已保存并热写回 handler.toml`);
    } catch (e) {
      onStatusToast(`保存路由组失败: ${String(e)}`);
    }
  };

  const renderRoutingGroupEditor = (isNew: boolean) => {
    if (!editingGroup) return null;
    return (
      <div
        className={`space-y-3 ${
          isNew
            ? "p-4 rounded-2xl bg-[var(--bg-canvas)] border border-sky-400/50"
            : "pt-2.5 border-t border-[var(--border-subtle)]"
        }`}
      >
        <div className="flex items-center justify-between">
          <span className="font-semibold text-xs text-sky-300">
            {isNew ? "新建路由组" : `同框编辑成员与配置 (${editingGroup.name})`}
          </span>
          <button
            type="button"
            onClick={() => {
              setEditingGroup(null);
              setEditingGroupOriginalName(null);
              setMemberSpecsInput({});
            }}
            className="p-1 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            title="收起编辑器"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label className="space-y-1">
            <span className="text-[11px] text-[var(--text-secondary)]">
              路由组名称
            </span>
            <input
              value={editingGroup.name}
              onChange={(e) =>
                setEditingGroup({ ...editingGroup, name: e.target.value })
              }
              className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none focus:border-[var(--border-strong)]"
            />
          </label>
          <label className="space-y-1 block">
            <span className="text-[11px] text-[var(--text-secondary)] block">
              调度策略
            </span>
            <CapsuleSelect
              value={editingGroup.strategy}
              onChange={(val) =>
                setEditingGroup({ ...editingGroup, strategy: val })
              }
              options={STRATEGIES.map((s) => ({
                value: s.id,
                label: `${s.label} · ${s.hint}`,
              }))}
              className="w-full font-mono bg-[var(--bg-card)]"
            />
          </label>
        </div>

        {/* Inline Editable Existing Members */}
        <div className="space-y-2">
          <div className="text-[11px] text-[var(--text-secondary)]">
            组内成员 ({editingGroup.members.length}) · 可直接在下方修改模型 / 专长 / 配额
          </div>
          {editingGroup.members.map((m, idx) => {
            const matchedProv = providers.find((p) => p.id === m.provider);
            const providerOpts = matchedProv || !m.provider
              ? providers.map((p) => ({
                  value: p.id,
                  label: p.display_name || p.id,
                }))
              : [
                  { value: m.provider, label: m.provider },
                  ...providers.map((p) => ({
                    value: p.id,
                    label: p.display_name || p.id,
                  })),
                ];
            const modelDatalistId = `rg-models-${idx}-${m.provider || "custom"}`;
            return (
              <div
                key={idx}
                className="p-2.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2 text-[11px]"
              >
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                  <div className="sm:col-span-2">
                    <CapsuleSelect
                      value={m.kind}
                      onChange={(val) => {
                        if (val === "cli_agent") {
                          updateDraftMember(idx, {
                            kind: "cli_agent",
                            adapter: m.adapter || "claude_code",
                            exec_env: m.exec_env || "host",
                            provider: m.exec_env || "host",
                          });
                        } else {
                          const p0 = providers[0];
                          updateDraftMember(idx, {
                            kind: "native_llm",
                            provider: m.provider || p0?.id || "openai",
                            model: m.model || p0?.models[0] || "default-model",
                            adapter: null,
                            exec_env: null,
                          });
                        }
                      }}
                      options={[
                        { value: "native_llm", label: "LLM" },
                        { value: "cli_agent", label: "CLI" },
                      ]}
                      className="w-full bg-[var(--bg-canvas)] font-mono"
                    />
                  </div>

                  {m.kind === "native_llm" ? (
                    <>
                      <div className="sm:col-span-3">
                        <CapsuleSelect
                          value={m.provider}
                          onChange={(val) => {
                            const p = providers.find((x) => x.id === val);
                            updateDraftMember(idx, {
                              provider: val,
                              model: p?.models[0] ?? m.model,
                            });
                          }}
                          options={providerOpts}
                          className="w-full bg-[var(--bg-canvas)] font-mono"
                        />
                      </div>
                      <div className="sm:col-span-3">
                        <input
                          list={modelDatalistId}
                          value={m.model}
                          onChange={(e) =>
                            updateDraftMember(idx, { model: e.target.value })
                          }
                          placeholder="模型 ID"
                          className="w-full px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none focus:border-[var(--border-strong)]"
                        />
                        {matchedProv && matchedProv.models.length > 0 && (
                          <datalist id={modelDatalistId}>
                            {matchedProv.models.map((mod) => (
                              <option key={mod} value={mod} />
                            ))}
                          </datalist>
                        )}
                      </div>
                    </>
                  ) : (
                    <div className="sm:col-span-6">
                      <CapsuleSelect
                        value={m.adapter || "claude_code"}
                        onChange={(val) =>
                          updateDraftMember(idx, {
                            adapter: val,
                            exec_env: val === "cyberstrike" ? "wsl_kali" : "host",
                            provider: val === "cyberstrike" ? "wsl_kali" : "host",
                          })
                        }
                        options={[
                          { value: "claude_code", label: "Claude Code CLI" },
                          { value: "codex", label: "Codex CLI" },
                          { value: "opencode", label: "OpenCode CLI" },
                          { value: "cyberstrike", label: "CyberStrike (WSL)" },
                          { value: "gemini_cli", label: "Gemini CLI" },
                        ]}
                        className="w-full bg-[var(--bg-canvas)] font-mono"
                      />
                    </div>
                  )}

                  <div className="sm:col-span-2">
                    <CapsuleSelect
                      value={String(m.role ?? "general")}
                      onChange={(val) =>
                        updateDraftMember(idx, {
                          role: val,
                        })
                      }
                      options={[
                        { value: "commander", label: "指挥官 Commander" },
                        { value: "soldier", label: "执行兵 Soldier" },
                        { value: "general", label: "通用 General" },
                      ]}
                      className="w-full bg-[var(--bg-canvas)] font-mono"
                    />
                  </div>

                  <div className="sm:col-span-2">
                    <input
                      value={memberSpecsInput[idx] ?? m.specialties.join(", ")}
                      onChange={(e) => {
                        const raw = e.target.value;
                        setMemberSpecsInput((prev) => ({ ...prev, [idx]: raw }));
                        updateDraftMember(idx, {
                          specialties: raw
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean),
                        });
                      }}
                      placeholder="专长 e.g. web"
                      className="w-full px-2.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                    />
                  </div>

                  <div className="sm:col-span-1">
                    <input
                      type="number"
                      min={0}
                      value={m.quota_limit ?? ""}
                      onChange={(e) => {
                        const val = e.target.value.trim();
                        const n = val ? Number(val) : null;
                        updateDraftMember(idx, {
                          quota_limit: n && n > 0 ? n : null,
                        });
                      }}
                      placeholder="配额"
                      title="配额上限（留空无限）"
                      className="w-full px-2 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                    />
                  </div>

                  <div className="sm:col-span-1 flex justify-end">
                    <button
                      type="button"
                      onClick={() => removeDraftMember(idx)}
                      className="text-rose-300 hover:text-rose-200 px-1.5 py-1 rounded-full hover:bg-rose-500/10"
                      title="移除该成员"
                    >
                      移除
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Add Member Row */}
        <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
          <div className="text-[11px] font-medium text-[var(--text-primary)]">
            添加新成员
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
            <CapsuleSelect
              value={newMemberKind}
              onChange={(val) =>
                setNewMemberKind(val === "cli_agent" ? "cli_agent" : "native_llm")
              }
              options={[
                { value: "native_llm", label: "供应商模型" },
                { value: "cli_agent", label: "外部 CLI Agent" },
              ]}
              className="w-full bg-[var(--bg-canvas)]"
            />
            {newMemberKind === "native_llm" ? (
              <>
                <CapsuleSelect
                  value={newMemberProvider}
                  onChange={(val) => {
                    setNewMemberProvider(val);
                    const p = providers.find((x) => x.id === val);
                    if (p?.models[0]) setNewMemberModel(p.models[0]);
                  }}
                  options={providers.map((p) => ({
                    value: p.id,
                    label: p.display_name || p.id,
                  }))}
                  className="w-full bg-[var(--bg-canvas)]"
                />
                <input
                  value={newMemberModel}
                  onChange={(e) => setNewMemberModel(e.target.value)}
                  placeholder="模型名称"
                  className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                />
              </>
            ) : (
              <div className="sm:col-span-2">
                <CapsuleSelect
                  value={newMemberAdapter}
                  onChange={setNewMemberAdapter}
                  options={[
                    { value: "claude_code", label: "Claude Code CLI" },
                    { value: "codex", label: "Codex CLI" },
                    { value: "opencode", label: "OpenCode CLI" },
                    { value: "cyberstrike", label: "CyberStrike (WSL)" },
                    { value: "gemini_cli", label: "Gemini CLI" },
                  ]}
                  className="w-full bg-[var(--bg-canvas)]"
                />
              </div>
            )}
            <input
              value={newMemberSpecialties}
              onChange={(e) => setNewMemberSpecialties(e.target.value)}
              placeholder="专长 e.g. web,pwn"
              className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
            />
          </div>
          <div className="flex items-center justify-between gap-2 pt-1">
            <input
              value={newMemberQuota}
              onChange={(e) => setNewMemberQuota(e.target.value)}
              placeholder="可选配额上限 (留空无限)"
              className="w-48 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
            />
            <button
              type="button"
              onClick={handleAddMemberToDraft}
              className="inline-flex items-center gap-1 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px]"
            >
              <Plus className="w-3 h-3" /> 添加到组
            </button>
          </div>
        </div>

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => {
              setEditingGroup(null);
              setEditingGroupOriginalName(null);
              setMemberSpecsInput({});
            }}
            className="px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)]"
          >
            取消
          </button>
          <button
            type="button"
            onClick={() => void handleSaveRoutingGroup()}
            className="inline-flex items-center gap-1 px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
          >
            <Check className="w-3.5 h-3.5" /> 保存路由组
          </button>
        </div>
      </div>
    );
  };

  const handleSavePrivacyMatrix = async (next: PrivacyConfigDto) => {
    setPrivacyCfg(next);
    try {
      const saved = await updatePrivacyConfig(next);
      setPrivacyCfg(saved);
      await onRefreshBootstrap();
      onStatusToast("隐私脱敏防线已热更新");
    } catch (e) {
      onStatusToast(`保存脱敏配置失败: ${String(e)}`);
    }
  };

  const handleRunPreflight = async () => {
    const res = await runPreflight(3);
    setPreflight(res);
    onStatusToast(
      res.all_required_ok ? "模型端点 Preflight 全部就绪" : "存在离线或未就绪端点",
    );
  };

  const handlePrivacyPreview = async () => {
    const res = await previewPrivacyMasking(privacySample);
    setPrivacyResult(res);
  };

  const navItems: { id: SettingsTab; label: string; icon: React.ReactNode }[] = [
    { id: "general", label: "通用", icon: <Sliders className="w-4 h-4" /> },
    { id: "theme", label: "主题", icon: <Palette className="w-4 h-4" /> },
    { id: "models", label: "模型与网关", icon: <Cpu className="w-4 h-4" /> },
    { id: "about", label: "关于", icon: <Info className="w-4 h-4" /> },
  ];

  return (
    <div className="h-full overflow-y-auto px-6 py-6">
      <div className="max-w-5xl mx-auto grid grid-cols-1 md:grid-cols-12 gap-6">
        {/* Left 3-item Capsule Navigation */}
        <div className="md:col-span-3 space-y-1.5">
          <div className="px-3 pb-1 text-xs font-semibold text-[var(--text-muted)] uppercase tracking-wider">
            设置
          </div>
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`w-full flex items-center gap-2.5 px-4 py-2 rounded-full text-xs font-medium transition ${
                tab === item.id
                  ? "bg-[var(--bg-card)] text-[var(--text-primary)] border border-[var(--border-subtle)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-card)]/50"
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </div>

        {/* Right Detail Panel */}
        <div className="md:col-span-9 space-y-5">
          {tab === "general" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                通用与运行网关设置
              </h2>

              <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      本地网关端口
                    </div>
                    <div className="text-[var(--text-secondary)] mt-0.5">
                      默认监听 6520，冲突时自动探测 6520..=6530。当前实际地址：{" "}
                      <span className="font-mono text-emerald-300">
                        {bootstrap.gateway_status.listen}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      value={settings.gateway_port}
                      onChange={(e) =>
                        setSettings({
                          ...settings,
                          gateway_port: Number(e.target.value) || 6520,
                        })
                      }
                      className="w-24 px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => void handleProbe()}
                      className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--border-strong)]"
                    >
                      冲突探测
                    </button>
                  </div>
                </div>
                {portProbe && (
                  <div className="p-2.5 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-sky-300">
                    [{portProbe.status}] {portProbe.detail} (建议端口:{" "}
                    {portProbe.suggested_port})
                  </div>
                )}
              </div>

              <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="text-[var(--text-secondary)]">默认并发数（主从 / 集群上限 1–16）</span>
                  <input
                    type="number"
                    min={1}
                    max={16}
                    value={settings.max_concurrency}
                    onChange={(e) => {
                      const v = Math.max(1, Math.min(16, Number(e.target.value) || 16));
                      setSettings({
                        ...settings,
                        max_concurrency: v,
                      });
                    }}
                    className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[var(--text-secondary)]">命令超时（秒）</span>
                  <input
                    type="number"
                    value={settings.default_timeout_secs}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        default_timeout_secs: Number(e.target.value) || 90,
                      })
                    }
                    className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                  />
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="text-[var(--text-secondary)]">
                    默认对话工作目录（未指定项目时自动按目的建子文件夹，默认 `~/.handler/workspaces`）
                  </span>
                  <div className="flex items-center gap-2">
                    <input
                      value={settings.default_work_dir}
                      onChange={(e) =>
                        setSettings({ ...settings, default_work_dir: e.target.value })
                      }
                      placeholder="~/.handler/workspaces"
                      className="flex-1 px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                    />
                    <button
                      type="button"
                      onClick={() =>
                        void pickLocalDirectory(
                          "wsl_kali",
                          settings.default_work_dir,
                        ).then((picked) => {
                          if (picked) {
                            setSettings({ ...settings, default_work_dir: picked });
                          }
                        })
                      }
                      className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--border-strong)] shrink-0"
                    >
                      选择
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void openLocalPath(settings.default_work_dir).catch((e) =>
                          onStatusToast(`打开目录失败: ${String(e)}`),
                        )
                      }
                      className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--border-strong)] shrink-0"
                    >
                      打开
                    </button>
                  </div>
                </label>
                <label className="sm:col-span-2 space-y-1">
                  <span className="text-[var(--text-secondary)]">显式项目工作区根目录</span>
                  <input
                    value={settings.workspace_root}
                    onChange={(e) =>
                      setSettings({ ...settings, workspace_root: e.target.value })
                    }
                    className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                  />
                </label>
                <div className="sm:col-span-2 flex justify-end pt-1">
                  <button
                    type="button"
                    onClick={() => void handleSaveGeneral(settings)}
                    className="px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
                  >
                    保存通用设置
                  </button>
                </div>
              </div>

              <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      默认集成终端 (Windows Shell)
                    </div>
                    <div className="text-[var(--text-secondary)] mt-0.5">
                      无 WSL 时默认通过本地 Windows Shell 执行工具与交互终端（UTF-8 无黑框）。
                    </div>
                  </div>
                  <div className="inline-flex items-center gap-1 p-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                    {(windowsShells.length > 0
                      ? windowsShells
                      : ([
                          {
                            kind: "power_shell",
                            id: "power_shell",
                            label: "PowerShell",
                            installed: true,
                            binary_path: null,
                            install_hint: "",
                          },
                          {
                            kind: "cmd",
                            id: "cmd",
                            label: "命令提示符",
                            installed: true,
                            binary_path: null,
                            install_hint: "",
                          },
                          {
                            kind: "git_bash",
                            id: "git_bash",
                            label: "git bash",
                            installed: false,
                            binary_path: null,
                            install_hint: "未检测到 Git Bash",
                          },
                        ] as WindowsShellAvailability[])
                    ).map((sh) => {
                      const active = hostPoolCfg.windows_shell === sh.id;
                      return (
                        <button
                          key={sh.id}
                          type="button"
                          disabled={!sh.installed}
                          title={sh.installed ? sh.binary_path || sh.label : sh.install_hint}
                          onClick={async () => {
                            try {
                              await setWindowsShell(sh.id);
                              setHostPoolCfg((p) => ({ ...p, windows_shell: sh.id }));
                              onStatusToast(`默认 Windows Shell 已切换为 ${sh.label}`);
                            } catch (e) {
                              onStatusToast(`切换 Shell 失败: ${String(e)}`);
                            }
                          }}
                          className={`px-3 py-1 rounded-full text-[11px] font-medium transition ${
                            !sh.installed
                              ? "opacity-40 cursor-not-allowed text-[var(--text-muted)]"
                              : active
                                ? "bg-[var(--accent-primary)] text-[var(--accent-fg)]"
                                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          }`}
                        >
                          {sh.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Shared Memory Embedding Config */}
              <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      Shared Memory 可选语义检索 (/v1/embeddings RRF)
                    </div>
                    <div className="text-[var(--text-secondary)] mt-0.5">
                      默认使用本地 SQLite FTS5 + [[slug]] 双向图扩散（零外部依赖）；启用后融合向量余弦 RRF 排序。
                    </div>
                  </div>
                  <div className="inline-flex items-center gap-2.5 shrink-0">
                    <span className="text-[var(--text-primary)] font-medium">启用向量检索</span>
                    <CapsuleSwitch
                      checked={embeddingCfg.enabled}
                      onChange={() =>
                        setEmbeddingCfg((prev) => ({ ...prev, enabled: !prev.enabled }))
                      }
                      ariaLabel="启用向量检索"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    value={embeddingCfg.base_url}
                    onChange={(e) =>
                      setEmbeddingCfg((prev) => ({ ...prev, base_url: e.target.value }))
                    }
                    placeholder="Base URL (如 https://api.openai.com/v1)"
                    className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                  />
                  <input
                    type="password"
                    value={embeddingCfg.api_key}
                    onChange={(e) =>
                      setEmbeddingCfg((prev) => ({ ...prev, api_key: e.target.value }))
                    }
                    placeholder="Embedding API Key"
                    className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                  />
                  <input
                    value={embeddingCfg.model}
                    onChange={(e) =>
                      setEmbeddingCfg((prev) => ({ ...prev, model: e.target.value }))
                    }
                    placeholder="Model (如 text-embedding-3-small)"
                    className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                  />
                </div>
                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const saved = await memoryUpdateEmbeddingConfig(embeddingCfg);
                        setEmbeddingCfg(saved);
                        onStatusToast("Shared Memory 向量检索配置已保存");
                      } catch (e) {
                        onStatusToast(`保存 Embedding 配置失败: ${String(e)}`);
                      }
                    }}
                    className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-primary)] font-medium"
                  >
                    保存 Memory Embedding 配置
                  </button>
                </div>
              </div>

              <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-emerald-400" /> 运行模式与物理断网锁
                  </div>
                  <div className="text-[var(--text-secondary)] mt-0.5">
                    `offline_solo` 自动屏蔽公网出站与非离线安全 MCP
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleModeSwitch("offline_solo")}
                    className={`px-3.5 py-1.5 rounded-full border ${
                      bootstrap.runtime_mode === "offline_solo"
                        ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                        : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                    }`}
                  >
                    Offline Solo
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleModeSwitch("cluster_src")}
                    className={`px-3.5 py-1.5 rounded-full border ${
                      bootstrap.runtime_mode === "cluster_src"
                        ? "bg-sky-500/15 border-sky-500/40 text-sky-300"
                        : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                    }`}
                  >
                    Cluster SRC
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await toggleEgressLock(
                        !bootstrap.gateway_status.egress_locked,
                      );
                      await onRefreshBootstrap();
                    }}
                    className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                  >
                    {bootstrap.gateway_status.egress_locked
                      ? "解锁外连"
                      : "启用断网锁"}
                  </button>
                </div>
              </div>
            </div>
          )}

          {tab === "theme" && (
            <div className="space-y-4">
              <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                界面主题与视觉密度
              </h2>

              <div className="grid grid-cols-3 gap-3 text-xs">
                {(
                  [
                    { id: "dark", label: "深色极简 (推荐)", desc: "#171717 / #212121" },
                    { id: "light", label: "浅色文档", desc: "#FFFFFF / #F3F4F6" },
                    { id: "system", label: "跟随系统", desc: "prefers-color-scheme" },
                  ] as const
                ).map((th) => (
                  <button
                    key={th.id}
                    type="button"
                    onClick={() =>
                      void handleSaveGeneral({ ...settings, theme: th.id })
                    }
                    className={`p-4 rounded-2xl border text-left transition ${
                      settings.theme === th.id
                        ? "bg-[var(--bg-card)] border-emerald-500/50"
                        : "bg-[var(--bg-card)] border-[var(--border-subtle)] opacity-80 hover:opacity-100"
                    }`}
                  >
                    <div className="font-semibold text-[var(--text-primary)]">
                      {th.label}
                    </div>
                    <div className="text-[11px] font-mono text-[var(--text-muted)] mt-1">
                      {th.desc}
                    </div>
                  </button>
                ))}
              </div>

              <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-between text-xs">
                <div>
                  <div className="font-semibold text-[var(--text-primary)]">
                    信息密度
                  </div>
                  <div className="text-[var(--text-secondary)]">
                    舒适留白 vs 紧凑信息密度
                  </div>
                </div>
                <div className="flex gap-2">
                  {(["comfortable", "compact"] as const).map((d) => (
                    <button
                      key={d}
                      type="button"
                      onClick={() =>
                        void handleSaveGeneral({ ...settings, density: d })
                      }
                      className={`px-3.5 py-1.5 rounded-full border ${
                        settings.density === d
                          ? "bg-[var(--accent-primary)] text-[var(--accent-fg)] border-transparent"
                          : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                      }`}
                    >
                      {d === "comfortable" ? "舒适" : "紧凑"}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {tab === "models" && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-lg font-semibold text-[var(--text-primary)]">
                  模型供应商、JEV 裁决模型与路由控制面
                </h2>

                {/* 3 Capsule Sub-tabs */}
                <div className="flex items-center gap-1 p-1 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs">
                  {(
                    [
                      { id: "providers", label: "模型供应商" },
                      { id: "jev", label: "JEV 裁决模型" },
                      { id: "routing", label: "路由与脱敏" },
                    ] as const
                  ).map((sub) => (
                    <button
                      key={sub.id}
                      type="button"
                      onClick={() => setModelSubTab(sub.id)}
                      className={`px-3 py-1 rounded-full font-medium transition ${
                        modelSubTab === sub.id
                          ? "bg-[var(--accent-primary)] text-[var(--accent-fg)]"
                          : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      }`}
                    >
                      {sub.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Sub-tab 1: Human-Friendly Model Providers */}
              {modelSubTab === "providers" && (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
                  {/* Provider List & Quick Presets */}
                  <div className="lg:col-span-5 space-y-3">
                    <div className="p-3 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
                      <div className="flex items-center justify-between px-1">
                        <span className="font-semibold text-[var(--text-primary)]">
                          已配置供应商 ({providers.length})
                        </span>
                        <button
                          type="button"
                          onClick={() => startNewProvider()}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] text-[11px] font-medium"
                        >
                          <Plus className="w-3 h-3" /> 新增
                        </button>
                      </div>

                      <div className="space-y-1.5">
                        {providers.map((p) => {
                          const active = !creatingNew && selectedProviderId === p.id;
                          return (
                            <button
                              key={p.id}
                              type="button"
                              onClick={() => loadProviderIntoEditor(p)}
                              className={`w-full p-2.5 rounded-2xl border text-left transition ${
                                active
                                  ? "bg-[var(--bg-canvas)] border-[var(--border-strong)]"
                                  : "bg-[var(--bg-canvas)]/45 border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-semibold text-[var(--text-primary)] truncate flex items-center gap-1.5">
                                  {p.is_local ? (
                                    <Laptop className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                                  ) : (
                                    <Cloud className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                                  )}
                                  <span className="truncate">{p.display_name}</span>
                                </span>
                                <span className="px-2 py-0.5 rounded-full bg-[var(--bg-card)] text-[10px] font-mono text-[var(--text-muted)] shrink-0">
                                  {p.models.length} 模型
                                </span>
                              </div>
                              <div className="text-[10px] font-mono text-[var(--text-muted)] truncate mt-1">
                                {p.id} · {p.base_url}
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    {/* Quick Presets */}
                    <div className="p-3 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2">
                      <div className="text-[11px] text-[var(--text-muted)] px-1">
                        快速添加模板
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {PROVIDER_PRESETS.map((preset) => (
                          <button
                            key={preset.id}
                            type="button"
                            onClick={() => startNewProvider(preset)}
                            className="px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[11px] text-[var(--text-primary)] transition"
                          >
                            + {preset.display_name}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>

                  {/* Provider Editor + Model Discovery & Search */}
                  <div className="lg:col-span-7 p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-sm text-[var(--text-primary)]">
                        {creatingNew ? "新建模型供应商" : `编辑供应商: ${editName || editId}`}
                      </span>
                      {!creatingNew && providers.length > 1 && (
                        <button
                          type="button"
                          onClick={() => void handleDeleteProvider()}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-rose-500/15 text-rose-300 text-[11px] hover:bg-rose-500/25"
                        >
                          <Trash2 className="w-3 h-3" /> 删除
                        </button>
                      )}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      <label className="space-y-1">
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          自定义名称（人性化显示）
                        </span>
                        <input
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          placeholder="例如：DeepSeek 生产主节点"
                          className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-primary)] outline-none"
                        />
                      </label>

                      <label className="space-y-1">
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          供应商 ID（配置键）
                        </span>
                        <input
                          value={editId}
                          disabled={!creatingNew}
                          onChange={(e) => setEditId(e.target.value)}
                          placeholder="e.g. deepseek_cloud"
                          className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none disabled:opacity-60"
                        />
                      </label>

                      <label className="sm:col-span-2 space-y-1">
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          API Base URL
                        </span>
                        <input
                          value={editUrl}
                          onChange={(e) => setEditUrl(e.target.value)}
                          placeholder="https://api.deepseek.com/v1"
                          className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                        />
                      </label>

                      <div className="space-y-1">
                        <span className="text-[11px] text-[var(--text-secondary)] block">
                          部署位置与协议
                        </span>
                        <div className="flex flex-wrap gap-1.5">
                          <button
                            type="button"
                            onClick={() => setEditIsLocal(true)}
                            className={`px-3 py-1 rounded-full border ${
                              editIsLocal
                                ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                                : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                            }`}
                          >
                            本地 Local
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditIsLocal(false)}
                            className={`px-3 py-1 rounded-full border ${
                              !editIsLocal
                                ? "bg-sky-500/15 border-sky-500/40 text-sky-300"
                                : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                            }`}
                          >
                            云端 Cloud
                          </button>
                        </div>
                      </div>

                      <label className="space-y-1">
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          API Key（自动经 DPAPI 加密入库）
                        </span>
                        <input
                          type="password"
                          value={editApiKey}
                          onChange={(e) => setEditApiKey(e.target.value)}
                          placeholder={editIsLocal ? "local-no-key (留空保留原设置)" : "sk-... (留空保持现有密钥)"}
                          className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                        />
                      </label>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <button
                        type="button"
                        disabled={fetchingModels}
                        onClick={() => void handleFetchModels()}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[var(--text-primary)]"
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 ${fetchingModels ? "animate-spin" : ""}`}
                        />
                        <span>拉取模型 (/v1/models)</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => void handleSaveProvider()}
                        className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>保存供应商</span>
                      </button>
                    </div>

                    {fetchResult && (
                      <div className="px-3 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[11px] font-mono text-[var(--text-secondary)]">
                        {fetchResult.reachable
                          ? `✅ 探活成功 (${fetchResult.latency_ms}ms) · 共 ${fetchResult.models.length} 个模型`
                          : `❌ 未连通: ${fetchResult.error || "unreachable"}`}
                      </div>
                    )}

                    {/* Search & View Models */}
                    <div className="pt-2 border-t border-[var(--border-subtle)] space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[var(--text-primary)]">
                          模型列表 ({filteredModels.length}/{editModels.length})
                        </span>
                        <div className="flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                          <Search className="w-3 h-3 text-[var(--text-muted)]" />
                          <input
                            value={modelSearch}
                            onChange={(e) => setModelSearch(e.target.value)}
                            placeholder="搜索查看模型..."
                            className="bg-transparent text-[11px] text-[var(--text-primary)] outline-none w-36"
                          />
                        </div>
                      </div>

                      <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto p-1">
                        {filteredModels.map((m) => (
                          <span
                            key={m}
                            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[11px] font-mono text-[var(--text-primary)]"
                          >
                            <button
                              type="button"
                              onClick={() => {
                                onSelectComposerModel?.(`${editId}/${m}`);
                                onStatusToast(`已将 ${editId}/${m} 设为输入框当前模型`);
                              }}
                              className="hover:text-emerald-300 transition"
                              title="点击设为输入框当前模型"
                            >
                              {m}
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setEditModels((prev) => prev.filter((x) => x !== m))
                              }
                              className="text-[var(--text-muted)] hover:text-rose-300"
                              title="移除模型"
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </span>
                        ))}
                        {filteredModels.length === 0 && (
                          <span className="text-[11px] text-[var(--text-muted)]">
                            暂无匹配模型，可点击「拉取模型」或在下方手动添加。
                          </span>
                        )}
                      </div>

                      <div className="flex gap-2">
                        <input
                          value={newModelInput}
                          onChange={(e) => setNewModelInput(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" && newModelInput.trim()) {
                              const id = newModelInput.trim();
                              if (!editModels.includes(id)) {
                                setEditModels((prev) => [...prev, id]);
                              }
                              setNewModelInput("");
                            }
                          }}
                          placeholder="手动添加模型 ID（回车加入）..."
                          className="flex-1 px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                        />
                        <button
                          type="button"
                          onClick={() => {
                            const id = newModelInput.trim();
                            if (id && !editModels.includes(id)) {
                              setEditModels((prev) => [...prev, id]);
                            }
                            setNewModelInput("");
                          }}
                          className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)]"
                        >
                          添加模型
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* Sub-tab 2: Unified Card-based JEV Judge Configuration (Phase 14) */}
              {modelSubTab === "jev" && (
                <div className="space-y-4 text-xs">
                  {/* Top Global Arbitration Policy Strip */}
                  <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Scale className="w-4 h-4 text-emerald-400" />
                        <span className="text-sm font-semibold text-[var(--text-primary)]">
                          全局裁决门控策略与优先级链
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => openNewJudgeModal("type_safe_jev")}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
                        >
                          <Plus className="w-3.5 h-3.5" /> 添加裁决模型
                        </button>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setJevForm({
                            ...jevForm,
                            hard_gate_first: !jevForm.hard_gate_first,
                          })
                        }
                        className={`px-3 py-1 rounded-full border ${
                          jevForm.hard_gate_first
                            ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                            : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                        }`}
                      >
                        HardGate 零 Token 优先: {jevForm.hard_gate_first ? "ON" : "OFF"}
                      </button>

                      <button
                        type="button"
                        onClick={() =>
                          setJevForm({
                            ...jevForm,
                            double_sign_high_severity: !jevForm.double_sign_high_severity,
                          })
                        }
                        className={`px-3 py-1 rounded-full border ${
                          jevForm.double_sign_high_severity
                            ? "bg-sky-500/15 border-sky-500/40 text-sky-300"
                            : "bg-[var(--bg-canvas)] border-[var(--border-subtle)] text-[var(--text-secondary)]"
                        }`}
                      >
                        高危双签: {jevForm.double_sign_high_severity ? "ON" : "OFF"}
                      </button>

                      <label className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                        <span className="text-[var(--text-muted)]">Confirm</span>
                        <input
                          type="number"
                          step="0.05"
                          min="0"
                          max="1"
                          value={jevForm.confirm_threshold}
                          onChange={(e) =>
                            setJevForm({
                              ...jevForm,
                              confirm_threshold: Number(e.target.value) || 0.85,
                            })
                          }
                          className="w-12 bg-transparent font-mono text-[var(--text-primary)] outline-none text-right"
                        />
                      </label>

                      <label className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]">
                        <span className="text-[var(--text-muted)]">Verify</span>
                        <input
                          type="number"
                          step="0.05"
                          min="0"
                          max="1"
                          value={jevForm.verify_threshold}
                          onChange={(e) =>
                            setJevForm({
                              ...jevForm,
                              verify_threshold: Number(e.target.value) || 0.4,
                            })
                          }
                          className="w-12 bg-transparent font-mono text-[var(--text-primary)] outline-none text-right"
                        />
                      </label>

                      <button
                        type="button"
                        onClick={() => void handleSaveJev()}
                        className="inline-flex items-center gap-1 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-strong)] text-[var(--text-primary)] hover:bg-[var(--bg-card-hover)]"
                      >
                        <Check className="w-3 h-3 text-emerald-400" /> 保存全局策略
                      </button>
                    </div>

                    {/* Quick Presets / Reuse Existing Model Providers */}
                    {providers.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11px] text-[var(--text-muted)]">
                        <span>快速复用已配置供应商作为裁判:</span>
                        {providers.slice(0, 4).map((p) => (
                          <button
                            key={p.id}
                            type="button"
                            onClick={() => openNewJudgeModal("local", p)}
                            className="px-2.5 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[var(--text-secondary)]"
                          >
                            + {p.display_name}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Card List matching Model Providers UI */}
                  <div className="space-y-2.5">
                    {bootstrap.judge_chain.map((item, idx) => {
                      const testRes = judgeTestResults[item.name];
                      const typeLabel =
                        item.kind === "type_safe_jev"
                          ? "TypeSafe JEV"
                          : item.kind === "general_llm"
                            ? "通用联网大模型"
                            : "本地 Strata / JEV";
                      const badgeTone =
                        item.kind === "type_safe_jev"
                          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                          : item.kind === "general_llm"
                            ? "bg-indigo-500/15 text-indigo-300 border-indigo-500/35"
                            : "bg-sky-500/15 text-sky-300 border-sky-500/35";

                      return (
                        <div
                          key={item.name}
                          className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-2.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2 min-w-0">
                              <span className="px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[10px] text-[var(--text-muted)]">
                                优先级 #{idx + 1}
                              </span>
                              <span
                                className={`px-2 py-0.5 rounded-full border text-[10px] font-medium ${badgeTone}`}
                              >
                                {typeLabel}
                              </span>
                              <span className="font-semibold text-sm text-[var(--text-primary)] truncate">
                                {item.name}
                              </span>
                              <span
                                className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${
                                  item.has_secret !== false
                                    ? "bg-emerald-500/10 text-emerald-300"
                                    : "bg-amber-500/10 text-amber-300"
                                }`}
                              >
                                {item.has_secret !== false
                                  ? "DPAPI 密钥就绪"
                                  : "待填密钥"}
                              </span>
                            </div>

                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                disabled={idx === 0}
                                onClick={() => void handleMoveJudgePriority(idx, -1)}
                                title="提高优先级"
                                className="p-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] disabled:opacity-35"
                              >
                                <ArrowUp className="w-3 h-3" />
                              </button>
                              <button
                                type="button"
                                disabled={idx === bootstrap.judge_chain.length - 1}
                                onClick={() => void handleMoveJudgePriority(idx, 1)}
                                title="降低优先级"
                                className="p-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] disabled:opacity-35"
                              >
                                <ArrowDown className="w-3 h-3" />
                              </button>
                              <button
                                type="button"
                                disabled={testingJudgeName === item.name}
                                onClick={() => void handleTestJudge(item.name)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/35 text-emerald-300"
                              >
                                <Activity className="w-3 h-3" />
                                <span>
                                  {testingJudgeName === item.name
                                    ? "探测中..."
                                    : "连通与模拟裁决测试"}
                                </span>
                              </button>
                              <CapsuleSwitch
                                checked={item.enabled}
                                onChange={async () => {
                                  await toggleJudgeChainEntry(item.name, !item.enabled);
                                  await onRefreshBootstrap();
                                }}
                                title={item.enabled ? "已启用" : "已停用"}
                              />
                              <button
                                type="button"
                                onClick={() => openEditJudgeCard(item)}
                                title="编辑裁决节点"
                                className="p-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                              >
                                <Edit3 className="w-3 h-3" />
                              </button>
                              <button
                                type="button"
                                onClick={async () => {
                                  try {
                                    await deleteJudgeEntry(item.name);
                                    await onRefreshBootstrap();
                                    onStatusToast(`已删除裁决节点: ${item.name}`);
                                  } catch (e) {
                                    onStatusToast(`删除失败: ${String(e)}`);
                                  }
                                }}
                                title="删除裁决节点"
                                className="p-1.5 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-300"
                              >
                                <Trash2 className="w-3 h-3" />
                              </button>
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[var(--text-secondary)]">
                            <span className="truncate">{item.detail}</span>
                            <span className="text-[var(--text-muted)]">
                              max_tokens={item.max_output_tokens} · cross_vote=
                              {item.cross_vote ? "ON" : "OFF"}
                            </span>
                          </div>

                          {testRes && (
                            <div
                              className={`p-2.5 rounded-xl border font-mono text-[11px] ${
                                testRes.reachable
                                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                                  : "bg-amber-500/10 border-amber-500/30 text-amber-200"
                              }`}
                            >
                              {testRes.reachable ? "✅" : "⚠"} {testRes.latency_ms}ms ·{" "}
                              {testRes.verdict_sample || "No sample"}
                              {testRes.error ? ` · ${testRes.error}` : ""}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {/* Judge Add/Edit Modal */}
                  {editingJudge && (
                    <div className="p-4 rounded-2xl bg-[var(--bg-canvas)] border border-[var(--border-strong)] space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-sm text-[var(--text-primary)]">
                          配置 JEV / 裁判节点 ({editingJudge.name})
                        </span>
                        <button
                          type="button"
                          onClick={() => setEditingJudge(null)}
                          className="p-1 rounded-full text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <label className="space-y-1">
                          <span className="text-[11px] text-[var(--text-secondary)]">
                            节点名称
                          </span>
                          <input
                            value={editingJudge.name}
                            onChange={(e) =>
                              setEditingJudge({ ...editingJudge, name: e.target.value })
                            }
                            className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                          />
                        </label>
                        <label className="space-y-1 block">
                          <span className="text-[11px] text-[var(--text-secondary)] block">
                            裁决类型
                          </span>
                          <CapsuleSelect
                            value={editingJudge.kind}
                            onChange={(val) =>
                              setEditingJudge({
                                ...editingJudge,
                                kind: val as
                                  | "type_safe_jev"
                                  | "general_llm"
                                  | "local",
                              })
                            }
                            options={[
                              { value: "type_safe_jev", label: "TypeSafe JEV 云端" },
                              { value: "general_llm", label: "通用联网大模型路由组" },
                              { value: "local", label: "本地 Strata / OpenAI 兼容" },
                            ]}
                            className="w-full font-mono bg-[var(--bg-card)]"
                          />
                        </label>

                        {editingJudge.kind === "general_llm" ? (
                          <label className="space-y-1 sm:col-span-2">
                            <span className="text-[11px] text-[var(--text-secondary)]">
                              仲裁路由组 (Routing Group)
                            </span>
                            <input
                              value={editingJudge.routing_group ?? ""}
                              onChange={(e) =>
                                setEditingJudge({
                                  ...editingJudge,
                                  routing_group: e.target.value,
                                })
                              }
                              className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                            />
                          </label>
                        ) : (
                          <>
                            <label className="space-y-1">
                              <span className="text-[11px] text-[var(--text-secondary)]">
                                Endpoint URL
                              </span>
                              <input
                                value={editingJudge.api_url ?? ""}
                                onChange={(e) =>
                                  setEditingJudge({
                                    ...editingJudge,
                                    api_url: e.target.value,
                                  })
                                }
                                className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                              />
                            </label>
                            <label className="space-y-1">
                              <span className="text-[11px] text-[var(--text-secondary)]">
                                模型名称
                              </span>
                              <input
                                value={editingJudge.model ?? ""}
                                onChange={(e) =>
                                  setEditingJudge({
                                    ...editingJudge,
                                    model: e.target.value,
                                  })
                                }
                                className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                              />
                            </label>
                          </>
                        )}

                        {editingJudge.kind === "type_safe_jev" && (
                          <label className="sm:col-span-2 space-y-1">
                            <span className="text-[11px] text-[var(--text-secondary)]">
                              DPAPI API Key（留空保持已有密钥）
                            </span>
                            <input
                              type="password"
                              value={editingJudge.api_key ?? ""}
                              onChange={(e) =>
                                setEditingJudge({
                                  ...editingJudge,
                                  api_key: e.target.value,
                                })
                              }
                              placeholder="jv_live_..."
                              className="w-full px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                            />
                          </label>
                        )}
                      </div>
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setEditingJudge(null)}
                          className="px-3.5 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)]"
                        >
                          取消
                        </button>
                        <button
                          type="button"
                          disabled={savingJudge}
                          onClick={() => void handleSaveJudgeCard()}
                          className="inline-flex items-center gap-1 px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
                        >
                          <Check className="w-3.5 h-3.5" />
                          <span>{savingJudge ? "保存中..." : "保存裁决节点"}</span>
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Sub-tab 3: Practical Routing Groups CRUD, DPAPI Secret Inventory & Privacy Matrix */}
              {modelSubTab === "routing" && (
                <div className="space-y-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-[11px] text-[var(--text-secondary)]">
                      支持多策略路由组增删改查、DPAPI 密钥资产审计与分类隐私防线，变更实时热写回 handler.toml。
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleRunPreflight()}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--border-strong)]"
                      >
                        <RefreshCw className="w-3.5 h-3.5" /> /v1/models 探活
                      </button>
                      <button
                        type="button"
                        onClick={openNewRoutingGroup}
                        className="inline-flex items-center gap-1 px-3.5 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
                      >
                        <Plus className="w-3.5 h-3.5" /> 新建路由组
                      </button>
                    </div>
                  </div>

                  {preflight && (
                    <div className="p-3 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-1 font-mono">
                      {preflight.results.map((r) => (
                        <div key={r.name} className="flex items-center justify-between">
                          <span>
                            {r.reachable ? "✅" : "❌"} {r.name} ({r.base_url})
                          </span>
                          <span className="text-[var(--text-muted)]">
                            {r.latency_ms}ms · models={r.available_models.length}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* 1. True Routing Group Manager */}
                  <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3">
                    <div className="flex items-center justify-between">
                      <div className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                        <Server className="w-4 h-4 text-sky-400" /> 路由组管理器 (legion / judge / local + 自定义)
                      </div>
                      <span className="text-[11px] font-mono text-[var(--text-muted)]">
                        {bootstrap.routing_groups.length} 个路由组
                      </span>
                    </div>

                    {/* Inline Editor When Creating a Brand-New Routing Group */}
                    {editingGroup && editingGroupOriginalName === null &&
                      renderRoutingGroupEditor(true)}

                    <div className="space-y-2.5">
                      {bootstrap.routing_groups.map((grp) => {
                        const isInlineEditing =
                          editingGroup !== null &&
                          editingGroupOriginalName === grp.name;
                        const isBuiltinGroup = Boolean(
                          grp.is_builtin || BUILTIN_ROUTE_GROUPS.has(grp.name),
                        );
                        const isTieredGroup =
                          grp.name === "legion" || grp.strategy === "delegent_tiered";
                        const handleQuickSwapRole = async (memberId: string, nextRole: "commander" | "soldier") => {
                          try {
                            const updatedMembers: RoutingGroupMemberInput[] = grp.members.map((mm) => ({
                              kind: mm.kind === "cli_agent" ? "cli_agent" : "native_llm",
                              id: mm.id,
                              provider: mm.provider,
                              model: mm.model,
                              max_ctx: 131072,
                              max_output_tokens: 8192,
                              adapter: mm.kind === "cli_agent" ? mm.model || mm.id : null,
                              exec_env: mm.kind === "cli_agent" ? mm.provider || "host" : null,
                              specialties: mm.specialties,
                              quota_limit: mm.quota_limit ?? null,
                              role: mm.id === memberId ? nextRole : (mm.role ?? "general"),
                              weight: mm.weight ?? 100,
                              enabled: mm.enabled ?? true,
                            }));
                            await upsertRoutingGroup({
                              name: grp.name,
                              strategy: grp.strategy,
                              members: updatedMembers,
                            });
                            await onRefreshBootstrap();
                            onStatusToast(
                              `已切换成员槽位为 ${nextRole === "commander" ? "指挥官 (Commander)" : "执行兵 (Soldier)"}`,
                            );
                          } catch (e) {
                            onStatusToast(`槽位切换失败: ${String(e)}`);
                          }
                        };
                        return (
                          <div
                            key={grp.name}
                            className={`p-3.5 rounded-2xl bg-[var(--bg-canvas)] border space-y-2.5 transition ${
                              isInlineEditing
                                ? "border-sky-400/60 shadow-[0_0_0_1px_rgba(56,189,248,0.2)]"
                                : "border-[var(--border-subtle)]"
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="font-mono font-semibold text-sm text-[var(--text-primary)]">
                                  {grp.name}
                                </span>
                                {grp.display_name && (
                                  <span className="text-[11px] text-[var(--text-secondary)]">
                                    {grp.display_name}
                                  </span>
                                )}
                                {isBuiltinGroup && (
                                  <span className="px-2 py-0.5 rounded-full bg-sky-500/12 border border-sky-500/30 text-[9.5px] text-sky-300">
                                    内置核心组
                                  </span>
                                )}
                                <span className="px-2 py-0.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[10px] text-[var(--text-muted)]">
                                  {grp.members.length} 成员
                                </span>
                              </div>

                              <div className="flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => openEditRoutingGroup(grp)}
                                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full border text-[11px] transition ${
                                    isInlineEditing
                                      ? "bg-sky-500/15 border-sky-400/50 text-sky-300"
                                      : "bg-[var(--bg-card)] border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--border-strong)]"
                                  }`}
                                >
                                  <Edit3 className="w-3 h-3" />
                                  <span>{isInlineEditing ? "收起编辑" : "编辑成员"}</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    if (!isBuiltinGroup) {
                                      const ok = window.confirm(`确认删除自定义路由组「${grp.name}」？`);
                                      if (!ok) return;
                                    }
                                    try {
                                      if (isInlineEditing) {
                                        setEditingGroup(null);
                                        setEditingGroupOriginalName(null);
                                      }
                                      await deleteRoutingGroup(grp.name);
                                      await onRefreshBootstrap();
                                      onStatusToast(
                                        isBuiltinGroup
                                          ? `内置路由组 ${grp.name} 已重置为默认配置`
                                          : `已删除自定义路由组: ${grp.name}`,
                                      );
                                    } catch (e) {
                                      onStatusToast(`${isBuiltinGroup ? "重置" : "删除"}失败: ${String(e)}`);
                                    }
                                  }}
                                  className={
                                    isBuiltinGroup
                                      ? "inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[10.5px]"
                                      : "p-1.5 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-300"
                                  }
                                  title={isBuiltinGroup ? "重置内置路由组为默认配置" : "删除自定义路由组"}
                                >
                                  {isBuiltinGroup ? (
                                    <>
                                      <RefreshCw className="w-3 h-3" />
                                      <span>重置为默认</span>
                                    </>
                                  ) : (
                                    <Trash2 className="w-3 h-3" />
                                  )}
                                </button>
                              </div>
                            </div>

                            {/* 5 Strategy Pills */}
                            <div className="flex flex-wrap gap-1">
                              {STRATEGIES.map((st) => (
                                <button
                                  key={st.id}
                                  type="button"
                                  title={st.hint}
                                  onClick={async () => {
                                    try {
                                      await updateGroupStrategy(grp.name, st.id);
                                      await onRefreshBootstrap();
                                      onStatusToast(`${grp.name} 策略已切换为 ${st.id}`);
                                    } catch (e) {
                                      onStatusToast(`策略更新失败: ${String(e)}`);
                                    }
                                  }}
                                  className={`px-2.5 py-0.5 rounded-full font-mono text-[10px] border transition ${
                                    grp.strategy === st.id
                                      ? "bg-[var(--accent-primary)] text-[var(--accent-fg)] border-transparent"
                                      : "bg-[var(--bg-card)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                                  }`}
                                >
                                  {st.label}
                                </button>
                              ))}
                            </div>

                            {isInlineEditing ? (
                              renderRoutingGroupEditor(false)
                            ) : isTieredGroup ? (
                              <div className="space-y-2.5">
                                {([
                                  {
                                    slot: "commander" as const,
                                    title: "指挥官（Commander）· 规划 / 漏洞链构造 / 综合报告",
                                    accent: "text-amber-300",
                                    items: grp.members.filter((m) => m.role === "commander"),
                                  },
                                  {
                                    slot: "soldier" as const,
                                    title: "执行兵（Soldier）· 侦察 / 扫描 / 初筛 / 批量工具验证",
                                    accent: "text-sky-300",
                                    items: grp.members.filter((m) => m.role !== "commander"),
                                  },
                                ]).map((sec) => (
                                  <div key={sec.slot} className="space-y-1">
                                    <div className={`text-[10.5px] font-semibold ${sec.accent}`}>
                                      {sec.title} ({sec.items.length})
                                    </div>
                                    {sec.items.length === 0 ? (
                                      <div className="px-3 py-1.5 rounded-xl bg-[var(--bg-card)]/60 border border-dashed border-[var(--border-subtle)] text-[10.5px] text-[var(--text-muted)]">
                                        暂无该槽位成员（点击「编辑成员」添加或从另一槽位一键互换）
                                      </div>
                                    ) : (
                                      sec.items.map((m) => {
                                        const label =
                                          m.model?.trim() || m.id?.trim() || m.kind || "agent";
                                        const swapTo = sec.slot === "commander" ? "soldier" : "commander";
                                        return (
                                          <div
                                            key={m.id}
                                            className="px-3 py-2 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2 text-[11px]"
                                          >
                                            <div className="flex items-center gap-2 min-w-0">
                                              <span
                                                className={`px-1.5 py-0.5 rounded font-mono text-[9.5px] ${
                                                  sec.slot === "commander"
                                                    ? "bg-amber-500/15 text-amber-300"
                                                    : "bg-sky-500/15 text-sky-300"
                                                }`}
                                              >
                                                {sec.slot === "commander" ? "Commander" : "Soldier"}
                                              </span>
                                              <span className="px-1.5 py-0.5 rounded bg-[var(--bg-canvas)] font-mono text-[10px] text-[var(--text-muted)]">
                                                {m.kind === "cli_agent" ? "CLI" : m.provider || "LLM"}
                                              </span>
                                              <span className="font-mono text-[var(--text-primary)] truncate">
                                                {label}
                                              </span>
                                            </div>
                                            <div className="flex items-center gap-2 shrink-0 font-mono text-[10px] text-[var(--text-muted)]">
                                              <button
                                                type="button"
                                                onClick={() => void handleQuickSwapRole(m.id, swapTo)}
                                                className="px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] hover:border-[var(--border-strong)] text-[10px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition"
                                                title="一键互换指挥官/执行兵槽位"
                                              >
                                                {swapTo === "commander" ? "升为指挥官" : "切为执行兵"}
                                              </button>
                                              <span>
                                                P95 {m.p95_latency_ms != null ? `${m.p95_latency_ms}ms` : "-"}
                                              </span>
                                            </div>
                                          </div>
                                        );
                                      })
                                    )}
                                  </div>
                                ))}
                              </div>
                            ) : (
                              /* Member Rows with Quota Bar & P95 Latency */
                              <div className="space-y-1.5">
                                {grp.members.map((m) => {
                                  const label =
                                    m.model?.trim() || m.id?.trim() || m.kind || "agent";
                                  const quotaPct = m.quota_limit
                                    ? Math.min(
                                        100,
                                        Math.round((m.quota_used / m.quota_limit) * 100),
                                      )
                                    : null;
                                  return (
                                    <div
                                      key={m.id}
                                      className="px-3 py-2 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-2 text-[11px]"
                                    >
                                      <div className="flex items-center gap-2 min-w-0">
                                        <span className="px-1.5 py-0.5 rounded bg-[var(--bg-canvas)] font-mono text-[10px] text-[var(--text-muted)]">
                                          {m.kind === "cli_agent" ? "CLI" : m.provider || "LLM"}
                                        </span>
                                        <span className="font-mono text-[var(--text-primary)] truncate">
                                          {label}
                                        </span>
                                        {m.role && m.role !== "general" && (
                                          <span className="px-1.5 py-0 rounded-full bg-sky-500/12 text-sky-300 font-mono text-[9.5px]">
                                            {m.role}
                                          </span>
                                        )}
                                        {m.specialties.length > 0 && (
                                          <span className="text-[10px] text-sky-300 font-mono">
                                            [{m.specialties.join(",")}]
                                          </span>
                                        )}
                                      </div>
                                      <div className="flex items-center gap-3 shrink-0 font-mono text-[10px] text-[var(--text-muted)]">
                                        {quotaPct !== null && (
                                          <span className="flex items-center gap-1.5">
                                            <span className="w-16 h-1.5 rounded-full bg-[var(--bg-canvas)] overflow-hidden inline-block">
                                              <span
                                                className="block h-full bg-emerald-400"
                                                style={{ width: `${Math.max(4, quotaPct)}%` }}
                                              />
                                            </span>
                                            <span>
                                              {m.quota_used}/{m.quota_limit}
                                            </span>
                                          </span>
                                        )}
                                        <span>
                                          P95 {m.p95_latency_ms != null ? `${m.p95_latency_ms}ms` : "-"}
                                        </span>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* 2. DPAPI / Keyring Secret Asset Inventory */}
                  <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3">
                    <div className="flex items-center justify-between">
                      <div className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                        <KeyRound className="w-4 h-4 text-amber-400" /> DPAPI / Keyring 密钥资产清单 ({bootstrap.gateway_status.secret_store})
                      </div>
                      <span className="text-[10px] text-[var(--text-muted)]">
                        永不回显明文
                      </span>
                    </div>

                    <div className="space-y-1.5">
                      {(bootstrap.secret_assets ?? []).map((asset) => (
                        <div
                          key={asset.name}
                          className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)]"
                        >
                          <div className="flex flex-wrap items-center gap-2 min-w-0">
                            <span className="font-mono font-semibold text-[var(--text-primary)]">
                              secret://{asset.name}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-mono ${
                                asset.exists_in_vault
                                  ? "bg-emerald-500/15 text-emerald-300"
                                  : "bg-amber-500/15 text-amber-300"
                              }`}
                            >
                              {asset.exists_in_vault ? "保险库就绪" : "待写入"}
                            </span>
                            {asset.referenced_by.map((refName) => (
                              <span
                                key={refName}
                                className="px-2 py-0.5 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono text-[10px] text-[var(--text-muted)]"
                              >
                                {refName}
                              </span>
                            ))}
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => {
                                onStatusToast(
                                  asset.referenced_by.length > 0
                                    ? `${asset.name} 引用方: ${asset.referenced_by.join(", ")}`
                                    : `${asset.name} 当前未被配置引用`,
                                );
                              }}
                              className="px-2.5 py-1 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[10px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                            >
                              检查引用
                            </button>
                            <button
                              type="button"
                              onClick={() => setSecretName(asset.name)}
                              className="px-2.5 py-1 rounded-full bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[10px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                            >
                              覆写
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleDeleteSecret(asset.name)}
                              className="p-1 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-300"
                              title="删除密钥"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>

                    <div className="flex flex-wrap gap-2 pt-1">
                      <input
                        value={secretName}
                        onChange={(e) => setSecretName(e.target.value)}
                        placeholder="密钥名 (e.g. deepseek_key)"
                        className="px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                      />
                      <input
                        type="password"
                        value={secretVal}
                        onChange={(e) => setSecretVal(e.target.value)}
                        placeholder="sk-..."
                        className="flex-1 min-w-[200px] px-3.5 py-1.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => void handleSaveSecret()}
                        className="px-4 py-1.5 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium"
                      >
                        加密存入 / 覆写
                      </button>
                    </div>
                  </div>

                  {/* 3. Categorized Privacy Defense Matrix + Collapsed Debug Sandbox */}
                  <div className="p-4 rounded-2xl bg-[var(--bg-card)] border border-[var(--border-subtle)] space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                        <ShieldCheck className="w-4 h-4 text-emerald-400" /> 分类隐私脱敏防线与无损还原
                      </span>
                      <div className="inline-flex items-center gap-2">
                        <span className="text-[11px] text-[var(--text-secondary)]">总防线</span>
                        <CapsuleSwitch
                          checked={privacyCfg.enabled}
                          onChange={() =>
                            void handleSavePrivacyMatrix({
                              ...privacyCfg,
                              enabled: !privacyCfg.enabled,
                            })
                          }
                          ariaLabel="隐私脱敏总防线"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                      {(
                        [
                          { key: "mask_private_ips", label: "私有 IPv4 / IPv6" },
                          { key: "mask_cookies", label: "Cookie / Session" },
                          { key: "mask_auth_tokens", label: "Bearer / JWT / API Key" },
                          { key: "mask_private_keys", label: "私钥 PEM 块" },
                          { key: "mask_internal_domains", label: "内网后缀域名" },
                        ] as const
                      ).map((rule) => (
                        <div
                          key={rule.key}
                          className="flex items-center justify-between px-3.5 py-2 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]"
                        >
                          <span className="text-[var(--text-primary)]">{rule.label}</span>
                          <CapsuleSwitch
                            checked={privacyCfg[rule.key]}
                            onChange={() =>
                              void handleSavePrivacyMatrix({
                                ...privacyCfg,
                                [rule.key]: !privacyCfg[rule.key],
                              })
                            }
                            ariaLabel={rule.label}
                          />
                        </div>
                      ))}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                      <div className="space-y-1.5">
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          自定义敏感域名
                        </div>
                        <div className="flex gap-1.5">
                          <input
                            value={newMaskDomain}
                            onChange={(e) => setNewMaskDomain(e.target.value)}
                            placeholder="例如 corp.internal"
                            className="flex-1 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              const d = newMaskDomain.trim();
                              if (!d) return;
                              setNewMaskDomain("");
                              void handleSavePrivacyMatrix({
                                ...privacyCfg,
                                custom_mask_domains: Array.from(
                                  new Set([...privacyCfg.custom_mask_domains, d]),
                                ),
                              });
                            }}
                            className="px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]"
                          >
                            添加
                          </button>
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {privacyCfg.custom_mask_domains.map((d) => (
                            <span
                              key={d}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[10px]"
                            >
                              <span>{d}</span>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleSavePrivacyMatrix({
                                    ...privacyCfg,
                                    custom_mask_domains: privacyCfg.custom_mask_domains.filter(
                                      (x) => x !== d,
                                    ),
                                  })
                                }
                              >
                                <X className="w-2.5 h-2.5" />
                              </button>
                            </span>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          自定义敏感关键词
                        </div>
                        <div className="flex gap-1.5">
                          <input
                            value={newMaskTerm}
                            onChange={(e) => setNewMaskTerm(e.target.value)}
                            placeholder="例如 INTERNAL_SECRET"
                            className="flex-1 px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-primary)] outline-none"
                          />
                          <button
                            type="button"
                            onClick={() => {
                              const t = newMaskTerm.trim();
                              if (!t) return;
                              setNewMaskTerm("");
                              void handleSavePrivacyMatrix({
                                ...privacyCfg,
                                custom_mask_terms: Array.from(
                                  new Set([...privacyCfg.custom_mask_terms, t]),
                                ),
                              });
                            }}
                            className="px-3 py-1 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)]"
                          >
                            添加
                          </button>
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {privacyCfg.custom_mask_terms.map((t) => (
                            <span
                              key={t}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[10px]"
                            >
                              <span>{t}</span>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleSavePrivacyMatrix({
                                    ...privacyCfg,
                                    custom_mask_terms: privacyCfg.custom_mask_terms.filter(
                                      (x) => x !== t,
                                    ),
                                  })
                                }
                              >
                                <X className="w-2.5 h-2.5" />
                              </button>
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>

                    {/* Collapsed Debug Sandbox */}
                    <div className="pt-2 border-t border-[var(--border-subtle)]">
                      <button
                        type="button"
                        onClick={() => setPrivacySandboxOpen((v) => !v)}
                        className="inline-flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        {privacySandboxOpen ? (
                          <ChevronDown className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" />
                        )}
                        <span>调试沙盒：测试当前脱敏与无损还原效果</span>
                      </button>

                      {privacySandboxOpen && (
                        <div className="mt-2.5 space-y-2">
                          <div className="flex justify-end">
                            <button
                              type="button"
                              onClick={() => void handlePrivacyPreview()}
                              className="px-3 py-1 rounded-full bg-[var(--accent-primary)] text-[var(--accent-fg)] font-medium text-[11px]"
                            >
                              <Activity className="w-3 h-3 inline mr-1" /> 运行脱敏测试
                            </button>
                          </div>
                          <textarea
                            rows={2}
                            value={privacySample}
                            onChange={(e) => setPrivacySample(e.target.value)}
                            className="w-full p-2.5 rounded-xl bg-[var(--bg-canvas)] border border-[var(--border-subtle)] font-mono text-[var(--text-primary)] outline-none"
                          />
                          {privacyResult && (
                            <pre className="p-2.5 rounded-xl bg-[var(--bg-canvas)] border border-emerald-500/30 font-mono text-[11px] text-emerald-300 whitespace-pre-wrap">
                              Masked ({privacyResult.replacements} replacements):
                              {"\n"}
                              {privacyResult.masked}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "about" && (
            <AboutView
              egressLocked={bootstrap.gateway_status.egress_locked}
              downloadProgress={updateDownloadProgress}
              onStatusToast={onStatusToast}
            />
          )}
        </div>
      </div>
    </div>
  );
};
