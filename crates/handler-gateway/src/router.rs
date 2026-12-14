use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use handler_core::{
    is_builtin_route_group, AgentGroupConfig, GlobalConfig, ProviderConfig, RouteMemberRole,
    RoutingStrategy,
};
use serde::{Deserialize, Serialize};

use crate::error::{GatewayError, GatewayResult};

const MAX_LATENCY_SAMPLES: usize = 64;

/// Live runtime state & telemetry for a single routing group member.
#[derive(Debug, Clone)]
pub struct MemberRuntimeState {
    pub order_idx: usize,
    pub id: String,
    pub kind: String,
    pub is_http_llm: bool,
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub api_key_ref: String,
    pub is_local: bool,
    pub max_ctx: usize,
    pub max_output_tokens: usize,
    pub specialties: Vec<String>,
    pub quota_limit: Option<u64>,
    pub quota_used: u64,
    pub cooldown_until: Option<Instant>,
    pub latency_ms_samples: VecDeque<u64>,
    pub total_requests: u64,
    pub total_errors: u64,
    pub rate_limited_count: u64,
    pub enabled: bool,
    pub role: RouteMemberRole,
    pub weight: u32,
}

impl MemberRuntimeState {
    pub fn remaining_quota(&self) -> u64 {
        self.quota_limit
            .map(|limit| limit.saturating_sub(self.quota_used))
            .unwrap_or(u64::MAX)
    }

    pub fn is_quota_exhausted(&self) -> bool {
        self.quota_limit
            .is_some_and(|limit| self.quota_used >= limit)
    }

    pub fn is_cooling_down(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| until > now)
    }

    pub fn p95_latency_ms(&self) -> Option<u64> {
        if self.latency_ms_samples.is_empty() {
            return None;
        }
        let mut sorted: Vec<u64> = self.latency_ms_samples.iter().copied().collect();
        sorted.sort_unstable();
        let idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
        let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
        Some(sorted[clamped])
    }

    pub fn is_http_eligible(&self, now: Instant, block_egress: bool) -> bool {
        self.enabled
            && self.is_http_llm
            && !self.base_url.trim().is_empty()
            && !self.is_quota_exhausted()
            && !self.is_cooling_down(now)
            && !(block_egress && !self.is_local)
    }

    pub fn to_telemetry(&self, now: Instant) -> MemberTelemetry {
        let cooldown_remaining_secs = self
            .cooldown_until
            .and_then(|until| until.checked_duration_since(now))
            .map(|d| d.as_secs())
            .unwrap_or(0);
        MemberTelemetry {
            id: self.id.clone(),
            kind: self.kind.clone(),
            provider: self.provider.clone(),
            model: self.model.clone(),
            is_local: self.is_local,
            enabled: self.enabled,
            specialties: self.specialties.clone(),
            quota_limit: self.quota_limit,
            quota_used: self.quota_used,
            remaining_quota: self.quota_limit.map(|_| self.remaining_quota()),
            p95_latency_ms: self.p95_latency_ms(),
            total_requests: self.total_requests,
            total_errors: self.total_errors,
            rate_limited_count: self.rate_limited_count,
            cooling_down: cooldown_remaining_secs > 0,
            cooldown_remaining_secs,
            role: self.role,
            weight: self.weight,
        }
    }
}

/// Serializable member snapshot exposed by `GET /v1/groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberTelemetry {
    pub id: String,
    pub kind: String,
    pub provider: String,
    pub model: String,
    pub is_local: bool,
    pub enabled: bool,
    pub specialties: Vec<String>,
    pub quota_limit: Option<u64>,
    pub quota_used: u64,
    pub remaining_quota: Option<u64>,
    pub p95_latency_ms: Option<u64>,
    pub total_requests: u64,
    pub total_errors: u64,
    pub rate_limited_count: u64,
    pub cooling_down: bool,
    pub cooldown_remaining_secs: u64,
    #[serde(default)]
    pub role: RouteMemberRole,
    #[serde(default = "default_telemetry_weight")]
    pub weight: u32,
}

fn default_telemetry_weight() -> u32 {
    100
}

/// Serializable routing group snapshot exposed by `GET /v1/groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTelemetry {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub is_builtin: bool,
    pub strategy: String,
    pub members: Vec<MemberTelemetry>,
}

#[derive(Debug, Clone)]
struct GroupState {
    display_name: Option<String>,
    is_builtin: bool,
    strategy: RoutingStrategy,
    members: Vec<MemberRuntimeState>,
}

/// Magpie-style concurrent routing pool supporting Delegent tiered commander/soldier,
/// quota, speed, drain-then-switch, and specialty routing.
pub struct GatewayRouter {
    groups: DashMap<String, GroupState>,
}

impl GatewayRouter {
    pub fn from_global_config(cfg: &GlobalConfig) -> Self {
        let groups = DashMap::new();
        for (group_name, group_cfg) in &cfg.agent_groups {
            let members = Self::build_member_states(group_cfg, &cfg.providers);
            groups.insert(
                group_name.clone(),
                GroupState {
                    display_name: group_cfg.display_name.clone(),
                    is_builtin: group_cfg.is_builtin || is_builtin_route_group(group_name),
                    strategy: group_cfg.parsed_strategy(),
                    members,
                },
            );
        }
        Self { groups }
    }

    fn build_member_states(
        group_cfg: &AgentGroupConfig,
        providers: &BTreeMap<String, ProviderConfig>,
    ) -> Vec<MemberRuntimeState> {
        let mut members = Vec::with_capacity(group_cfg.members.len());
        for (idx, m) in group_cfg.members.iter().enumerate() {
            let is_http_llm = m.kind == "native_llm";
            let (base_url, api_key_ref, is_local) = if is_http_llm {
                if let Some(provider) = providers.get(&m.provider) {
                    let key_ref = m
                        .api_key_ref
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| provider.effective_key_ref())
                        .to_string();
                    (provider.base_url.clone(), key_ref, provider.is_loopback())
                } else {
                    (
                        String::new(),
                        m.api_key_ref.clone().unwrap_or_default(),
                        false,
                    )
                }
            } else {
                (
                    String::new(),
                    m.api_key_ref.clone().unwrap_or_default(),
                    m.exec_env.as_deref() != Some("remote"),
                )
            };

            let id = m.id.clone().unwrap_or_else(|| {
                if !m.model.is_empty() {
                    format!("{}:{}:{}", m.provider, m.model, idx)
                } else if let Some(ref adapter) = m.adapter {
                    format!("cli:{adapter}:{idx}")
                } else {
                    format!("member:{idx}")
                }
            });

            members.push(MemberRuntimeState {
                order_idx: idx,
                id,
                kind: m.kind.clone(),
                is_http_llm,
                provider: m.provider.clone(),
                model: m.model.clone(),
                base_url,
                api_key_ref,
                is_local,
                max_ctx: m.max_ctx,
                max_output_tokens: m.max_output_tokens,
                specialties: m.specialties.clone(),
                quota_limit: m.quota_limit,
                quota_used: 0,
                cooldown_until: None,
                latency_ms_samples: VecDeque::with_capacity(MAX_LATENCY_SAMPLES),
                total_requests: 0,
                total_errors: 0,
                rate_limited_count: 0,
                enabled: m.enabled,
                role: m.role,
                weight: m.weight.max(1),
            });
        }
        members
    }

    pub fn upsert_group(
        &self,
        name: &str,
        group_cfg: &AgentGroupConfig,
        providers: &BTreeMap<String, ProviderConfig>,
    ) {
        let members = Self::build_member_states(group_cfg, providers);
        self.groups.insert(
            name.to_string(),
            GroupState {
                display_name: group_cfg.display_name.clone(),
                is_builtin: group_cfg.is_builtin || is_builtin_route_group(name),
                strategy: group_cfg.parsed_strategy(),
                members,
            },
        );
    }

    pub fn delete_group(&self, name: &str) -> bool {
        self.groups.remove(name).is_some()
    }

    pub fn set_group_strategy(&self, name: &str, strategy: RoutingStrategy) -> bool {
        if let Some(mut group) = self.groups.get_mut(name) {
            group.strategy = strategy;
            true
        } else {
            false
        }
    }

    /// Resolves `"group/<name>"`, `<name>`, or a member model/id back to a registered group name.
    pub fn resolve_group_name(&self, group_or_model: &str) -> Option<String> {
        let stripped = group_or_model
            .trim()
            .strip_prefix("group/")
            .unwrap_or(group_or_model.trim());
        if self.groups.contains_key(stripped) {
            return Some(stripped.to_string());
        }
        // v0.6.5 migration alias resolution for saved conversations / legacy group references
        let legacy_target = match stripped {
            "offline_solo" => Some("local"),
            "deep_audit" | "web_assault" => Some("legion"),
            "ultra-judge" => Some("judge"),
            s if s.starts_with("profile_") => Some("local"),
            _ => None,
        };
        if let Some(mapped) = legacy_target {
            if self.groups.contains_key(mapped) {
                return Some(mapped.to_string());
            }
        }
        for entry in self.groups.iter() {
            if entry
                .value()
                .members
                .iter()
                .any(|m| m.is_http_llm && (m.model == stripped || m.id == stripped))
            {
                return Some(entry.key().clone());
            }
        }
        None
    }

    /// Returns the preferred primary routing group (`legion` -> `main` -> `default` -> `primary` -> `auto` -> `local` -> first configured group).
    pub fn first_group_name(&self) -> Option<String> {
        for preferred in ["legion", "main", "default", "primary", "auto", "local"] {
            if self.groups.contains_key(preferred) {
                return Some(preferred.to_string());
            }
        }
        let mut names: Vec<String> = self.groups.iter().map(|e| e.key().clone()).collect();
        names.sort();
        names.into_iter().next()
    }

    /// Selects ordered eligible HTTP LLM candidates specifically targeting a Delegent slot role
    /// (`Commander`, `Soldier`, or `General`). Falls back gracefully to other enabled members
    /// in the same group if the requested slot has no healthy member.
    pub fn select_candidates_for_role(
        &self,
        group_name: &str,
        role: RouteMemberRole,
        block_egress: bool,
    ) -> GatewayResult<Vec<MemberRuntimeState>> {
        let specialty = match role {
            RouteMemberRole::Commander => Some("commander"),
            RouteMemberRole::Soldier => Some("soldier"),
            RouteMemberRole::General => None,
        };
        self.select_candidates(group_name, specialty, block_egress)
    }

    /// Selects ordered eligible HTTP LLM candidates for a group according to its routing strategy.
    pub fn select_candidates(
        &self,
        group_name: &str,
        specialty: Option<&str>,
        block_egress: bool,
    ) -> GatewayResult<Vec<MemberRuntimeState>> {
        let clean = group_name
            .trim()
            .strip_prefix("group/")
            .unwrap_or(group_name.trim());
        let group = self
            .groups
            .get(clean)
            .ok_or_else(|| GatewayError::GroupNotFound(clean.to_string()))?;

        let now = Instant::now();
        let mut eligible: Vec<MemberRuntimeState> = group
            .members
            .iter()
            .filter(|m| m.is_http_eligible(now, block_egress))
            .cloned()
            .collect();

        if eligible.is_empty() {
            let blocked_by_egress = block_egress
                && group
                    .members
                    .iter()
                    .any(|m| m.is_http_eligible(now, false) && !m.is_local);
            if blocked_by_egress {
                return Err(GatewayError::EgressBlocked(format!(
                    "all eligible members in group '{clean}' require outbound internet access"
                )));
            }
            return Err(GatewayError::NoHealthyMember(clean.to_string()));
        }

        match group.strategy {
            RoutingStrategy::DelegentTiered => {
                // Delegent tiered routing (`design-v0-6-5.md` §4.1):
                // Commander handles primary planning/reasoning/chain synthesis;
                // Soldier handles recon/scan/worker/triage/log-filtering sub-tasks.
                let want_role = match specialty.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
                    Some(s)
                        if s.starts_with("soldier")
                            || s.starts_with("worker")
                            || s.starts_with("recon")
                            || s.starts_with("scan")
                            || s.starts_with("triage")
                            || s.starts_with("fast") =>
                    {
                        RouteMemberRole::Soldier
                    }
                    Some("general") => RouteMemberRole::General,
                    _ => RouteMemberRole::Commander,
                };
                eligible.sort_by(|a, b| {
                    let a_rank = delegent_role_rank(a.role, want_role);
                    let b_rank = delegent_role_rank(b.role, want_role);
                    a_rank
                        .cmp(&b_rank)
                        .then_with(|| b.weight.cmp(&a.weight))
                        .then_with(|| {
                            a.p95_latency_ms()
                                .unwrap_or(0)
                                .cmp(&b.p95_latency_ms().unwrap_or(0))
                        })
                        .then_with(|| a.order_idx.cmp(&b.order_idx))
                });
            }
            RoutingStrategy::QuotaFirst => {
                eligible.sort_by(|a, b| {
                    b.remaining_quota()
                        .cmp(&a.remaining_quota())
                        .then_with(|| a.order_idx.cmp(&b.order_idx))
                });
            }
            RoutingStrategy::SpeedFirst => {
                eligible.sort_by(|a, b| {
                    a.p95_latency_ms()
                        .unwrap_or(0)
                        .cmp(&b.p95_latency_ms().unwrap_or(0))
                        .then_with(|| a.order_idx.cmp(&b.order_idx))
                });
            }
            RoutingStrategy::DrainThenSwitch | RoutingStrategy::Fallback => {
                eligible.sort_by_key(|m| m.order_idx);
            }
            RoutingStrategy::SpecialtyMatch => {
                let target_spec = specialty.map(|s| s.trim().to_ascii_lowercase());
                eligible.sort_by(|a, b| {
                    let a_match = target_spec.as_ref().is_some_and(|sp| {
                        a.specialties.iter().any(|s| s.eq_ignore_ascii_case(sp))
                    });
                    let b_match = target_spec.as_ref().is_some_and(|sp| {
                        b.specialties.iter().any(|s| s.eq_ignore_ascii_case(sp))
                    });
                    b_match
                        .cmp(&a_match)
                        .then_with(|| b.remaining_quota().cmp(&a.remaining_quota()))
                        .then_with(|| a.order_idx.cmp(&b.order_idx))
                });
            }
        }

        Ok(eligible)
    }

    pub fn record_success(
        &self,
        group_name: &str,
        member_id: &str,
        latency_ms: u64,
        quota_units: u64,
    ) {
        if let Some(mut group) = self.groups.get_mut(group_name) {
            if let Some(m) = group.members.iter_mut().find(|m| m.id == member_id) {
                m.total_requests += 1;
                m.quota_used = m.quota_used.saturating_add(quota_units.max(1));
                m.cooldown_until = None;
                if m.latency_ms_samples.len() >= MAX_LATENCY_SAMPLES {
                    m.latency_ms_samples.pop_front();
                }
                m.latency_ms_samples.push_back(latency_ms);
            }
        }
    }

    pub fn record_rate_limited(&self, group_name: &str, member_id: &str, cooldown_secs: u64) {
        if let Some(mut group) = self.groups.get_mut(group_name) {
            if let Some(m) = group.members.iter_mut().find(|m| m.id == member_id) {
                m.total_requests += 1;
                m.total_errors += 1;
                m.rate_limited_count += 1;
                m.cooldown_until =
                    Some(Instant::now() + Duration::from_secs(cooldown_secs.max(1)));
            }
        }
    }

    pub fn record_failure(&self, group_name: &str, member_id: &str, cooldown_secs: u64) {
        if let Some(mut group) = self.groups.get_mut(group_name) {
            if let Some(m) = group.members.iter_mut().find(|m| m.id == member_id) {
                m.total_requests += 1;
                m.total_errors += 1;
                if cooldown_secs > 0 {
                    m.cooldown_until = Some(Instant::now() + Duration::from_secs(cooldown_secs));
                }
            }
        }
    }

    /// Test/admin helper to manually consume quota on a member.
    pub fn add_quota_usage(&self, group_name: &str, member_id: &str, units: u64) {
        if let Some(mut group) = self.groups.get_mut(group_name) {
            if let Some(m) = group.members.iter_mut().find(|m| m.id == member_id) {
                m.quota_used = m.quota_used.saturating_add(units);
            }
        }
    }

    /// Returns a sorted snapshot of all routing groups and member telemetry.
    pub fn list_group_telemetry(&self) -> Vec<GroupTelemetry> {
        let now = Instant::now();
        let mut list: Vec<GroupTelemetry> = self
            .groups
            .iter()
            .map(|entry| {
                let mut members: Vec<MemberTelemetry> = entry
                    .value()
                    .members
                    .iter()
                    .map(|m| m.to_telemetry(now))
                    .collect();
                members.sort_by_key(|m| m.id.clone());
                GroupTelemetry {
                    name: entry.key().clone(),
                    display_name: entry.value().display_name.clone(),
                    is_builtin: entry.value().is_builtin,
                    strategy: entry.value().strategy.as_str().to_string(),
                    members,
                }
            })
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }
}

fn delegent_role_rank(member_role: RouteMemberRole, desired: RouteMemberRole) -> u8 {
    if member_role == desired {
        0
    } else if member_role == RouteMemberRole::General {
        1
    } else {
        2
    }
}
