use handler_core::{
    AgentMessageRecord, ChatMessageRecord, CoreStateBlock, EdgeRelation, GraphEdge, GraphNode,
    JudgeSource, NodeType, ResearchGraph, RunMode, RunRecord, RunStatus, SessionMessageRecord,
    StateAnchor, Verdict, VerdictStatus, Workspace,
};
use handler_store::{export_json, export_mermaid, write_exports, GraphEvent, GraphStore, StoreError};
use tempfile::TempDir;

#[test]
fn sqlite_graph_crud_and_all_variants() {
    let store = GraphStore::open_in_memory().expect("open in-memory store");

    let run = RunRecord::new(
        "http://127.0.0.1:8000",
        "Verify SQLi and admin bypass",
        RunMode::OfflineSolo,
        "strata/groy-m",
    )
    .with_id("run_phase1_crud");
    store.create_run(&run).expect("create run");

    let loaded_run = store.get_run(&run.id).expect("get run");
    assert_eq!(loaded_run.target, run.target);
    assert_eq!(loaded_run.status, RunStatus::Running);

    let n_hyp = GraphNode::new(
        &run.id,
        NodeType::Hypothesis,
        "Possible SQLi on /search?q=",
        "Search endpoint reflects DB query behavior.",
    )
    .with_id("hyp_1");

    let n_task = GraphNode::new(
        &run.id,
        NodeType::MicroTask,
        "Run three-gate SQLi probe",
        "Attach sqli-three-gate skill and compare baseline vs boolean probes.",
    )
    .with_id("task_1");

    let n_action = GraphNode::new(
        &run.id,
        NodeType::Action,
        "Execute http_diff.py against /search",
        "Ran baseline and boolean probes in scratch.",
    )
    .with_id("act_1")
    .with_evidence_path("artifacts/run_phase1_crud/act_001.log");

    let n_evid = GraphNode::new(
        &run.id,
        NodeType::Evidence,
        "Diff log shows boolean divergence",
        "True payload matches baseline 200 (1420B); false payload returns 200 (210B).",
    )
    .with_id("evid_1")
    .with_evidence_path("artifacts/run_phase1_crud/act_001_diff.json");

    let verdict = Verdict::Confirmed {
        confidence: 0.98,
        source: JudgeSource::HardGate,
        summary: "Deterministic three-gate boolean SQLi confirmed".to_string(),
        evidence_path: "artifacts/run_phase1_crud/act_001_diff.json".to_string(),
    };
    let n_verdict = GraphNode::new(
        &run.id,
        NodeType::Verdict,
        "SQLi Confirmed on /search?q=",
        "Confirmed via HardGate differential proof.",
    )
    .with_id("verdict_1")
    .with_verdict(&verdict)
    .with_metadata_json(r#"{"skill":"sqli-three-gate"}"#);

    let n_lesson = GraphNode::new(
        &run.id,
        NodeType::Lesson,
        "Quote-based boolean diff cleanly separates WAF 500s",
        "Paired 1=1 vs 1=2 probes avoided false positive.",
    )
    .with_id("lesson_1");

    for node in [&n_hyp, &n_task, &n_action, &n_evid, &n_verdict, &n_lesson] {
        store.insert_node(node).expect("insert node");
    }

    let edges = [
        GraphEdge::new(&run.id, &n_hyp.id, &n_task.id, EdgeRelation::Derives),
        GraphEdge::new(&run.id, &n_task.id, &n_action.id, EdgeRelation::Tests),
        GraphEdge::new(&run.id, &n_action.id, &n_evid.id, EdgeRelation::Produces),
        GraphEdge::new(&run.id, &n_evid.id, &n_verdict.id, EdgeRelation::JudgedBy),
        GraphEdge::new(&run.id, &n_verdict.id, &n_lesson.id, EdgeRelation::BranchesTo),
    ];
    for edge in &edges {
        store.insert_edge(edge).expect("insert edge");
    }

    let confirmed = store
        .list_confirmed_nodes(&run.id)
        .expect("list confirmed nodes");
    assert_eq!(confirmed.len(), 1);
    assert_eq!(confirmed[0].id, n_verdict.id);
    assert_eq!(confirmed[0].verdict_status, Some(VerdictStatus::Confirmed));

    store
        .update_run_status(&run.id, RunStatus::Completed)
        .expect("update run status");

    let graph = store.load_graph(&run.id).expect("load graph");
    assert_eq!(graph.run.status, RunStatus::Completed);
    assert_eq!(graph.nodes.len(), 6);
    assert_eq!(graph.edges.len(), 5);
    assert_eq!(graph.confirmed_nodes().len(), 1);
}

#[test]
fn zero_schrodinger_guard_blocks_confirmed_without_evidence() {
    let store = GraphStore::open_in_memory().expect("open in-memory store");
    let run = RunRecord::new("10.0.0.1", "Test guard", RunMode::OfflineSolo, "groy-m")
        .with_id("run_guard");
    store.create_run(&run).expect("create run");

    let mut bad_node = GraphNode::new(
        &run.id,
        NodeType::Verdict,
        "Hallucinated RCE",
        "Claimed without log file.",
    )
    .with_id("bad_verdict");
    bad_node.verdict_status = Some(VerdictStatus::Confirmed);
    bad_node.confidence = Some(0.95);

    let err = store.insert_node(&bad_node);
    assert!(matches!(err, Err(StoreError::InvariantViolation(_))));

    // Insert as NeedsVerify first, then confirm only with valid evidence_path.
    let pending = GraphNode::new(
        &run.id,
        NodeType::Verdict,
        "Pending finding",
        "Needs deterministic proof.",
    )
    .with_id("pending_1");
    store.insert_node(&pending).expect("insert pending node");

    let needs_verify = Verdict::NeedsVerify {
        confidence: 0.6,
        next_probe_hint: "Run baseline diff".to_string(),
    };
    store
        .update_node_verdict(&pending.id, &needs_verify)
        .expect("mark needs_verify");

    let valid_confirm = Verdict::Confirmed {
        confidence: 0.92,
        source: JudgeSource::OfflineLocal,
        summary: "Verified against baseline".to_string(),
        evidence_path: "artifacts/run_guard/proof.log".to_string(),
    };
    store
        .update_node_verdict(&pending.id, &valid_confirm)
        .expect("confirm with evidence_path");

    let updated = store.get_node(&pending.id).expect("reload updated node");
    assert_eq!(updated.verdict_status, Some(VerdictStatus::Confirmed));
    assert_eq!(
        updated.evidence_path.as_deref(),
        Some("artifacts/run_guard/proof.log")
    );
}

#[test]
fn mermaid_and_json_export_and_workspace_isolation() {
    let temp = TempDir::new().expect("create temp dir");
    let ws1 = Workspace::init(temp.path(), "target-alpha").expect("init ws1");
    let ws2 = Workspace::init(temp.path(), "target-beta").expect("init ws2");

    let store1 = GraphStore::open(&ws1.graph_db_path()).expect("open ws1 db");
    let store2 = GraphStore::open(&ws2.graph_db_path()).expect("open ws2 db");

    let run1 = RunRecord::new("alpha.local", "Enumerate alpha", RunMode::OfflineSolo, "groy-m")
        .with_id("run_alpha");
    store1.create_run(&run1).expect("create run1");

    let n1 = GraphNode::new(
        &run1.id,
        NodeType::Hypothesis,
        "Check \"admin\" & <debug> port",
        "Escaped label check",
    )
    .with_id("1_hyp");
    let n2 = GraphNode::new(
        &run1.id,
        NodeType::Verdict,
        "Confirmed port 8080",
        "Banner verified",
    )
    .with_id("verdict_8080")
    .with_verdict(&Verdict::Confirmed {
        confidence: 1.0,
        source: JudgeSource::HardGate,
        summary: "Open port 8080 banner".to_string(),
        evidence_path: "artifacts/run_alpha/nmap.log".to_string(),
    });
    store1.insert_node(&n1).expect("insert n1");
    store1.insert_node(&n2).expect("insert n2");
    store1
        .insert_edge(&GraphEdge::new(
            &run1.id,
            &n1.id,
            &n2.id,
            EdgeRelation::JudgedBy,
        ))
        .expect("insert edge");

    let graph1 = store1.load_graph(&run1.id).expect("load graph1");
    let mermaid = export_mermaid(&graph1);
    assert!(mermaid.starts_with("%% Handler Run: run_alpha"));
    assert!(mermaid.contains("flowchart TD"));
    assert!(mermaid.contains("n_1_hyp([\"[hypothesis] Check &quot;admin&quot; &amp; &lt;debug&gt; port\"])"));
    assert!(mermaid.contains("verdict_8080{\"[verdict] Confirmed port 8080 [CONFIRMED 1.00]\"}"));
    assert!(mermaid.contains("n_1_hyp -->|\"judged_by\"| verdict_8080"));
    assert!(mermaid.contains("class verdict_8080 confirmed"));
    assert!(mermaid.contains("classDef confirmed"));

    let json_text = export_json(&graph1).expect("export json");
    let roundtrip: ResearchGraph = serde_json::from_str(&json_text).expect("roundtrip json");
    assert_eq!(roundtrip, graph1);

    let (mmd_path, json_path) = write_exports(&graph1, &ws1.reports_dir()).expect("write exports");
    assert!(mmd_path.is_file());
    assert!(json_path.is_file());

    // Ensure workspace 2 remains completely isolated.
    assert!(store2.list_runs().expect("list ws2 runs").is_empty());
    assert!(!ws2.reports_dir().join("flow.mmd").exists());
}

#[test]
fn graph_store_broadcasts_realtime_events() {
    let mut store = GraphStore::open_in_memory().expect("open in-memory store");
    let mut rx = store.enable_event_stream(32);

    let run = RunRecord::new("127.0.0.1", "Event stream check", RunMode::ClusterSrc, "swarm")
        .with_id("run_events");
    store.create_run(&run).expect("create run");

    let hyp = GraphNode::new(&run.id, NodeType::Hypothesis, "H1", "Hypothesis 1").with_id("h1");
    let ev = GraphNode::new(&run.id, NodeType::Verdict, "V1", "Pending")
        .with_id("v1")
        .with_evidence_path("artifacts/run_events/v1.log");
    store.insert_node(&hyp).expect("insert hyp");
    store.insert_node(&ev).expect("insert ev");

    let verdict = Verdict::Confirmed {
        confidence: 0.95,
        source: JudgeSource::HardGate,
        summary: "Verified".to_string(),
        evidence_path: "artifacts/run_events/v1.log".to_string(),
    };
    store
        .update_node_verdict(&ev.id, &verdict)
        .expect("update verdict");
    store
        .insert_edge(&GraphEdge::new(
            &run.id,
            &hyp.id,
            &ev.id,
            EdgeRelation::Tests,
        ))
        .expect("insert edge");
    store
        .update_run_status(&run.id, RunStatus::Completed)
        .expect("complete run");

    assert!(matches!(rx.try_recv().unwrap(), GraphEvent::RunCreated { .. }));
    assert!(matches!(rx.try_recv().unwrap(), GraphEvent::NodeInserted { .. }));
    assert!(matches!(rx.try_recv().unwrap(), GraphEvent::NodeInserted { .. }));
    assert!(matches!(rx.try_recv().unwrap(), GraphEvent::VerdictUpdated { .. }));
    assert!(matches!(rx.try_recv().unwrap(), GraphEvent::EdgeInserted { .. }));
    assert!(matches!(rx.try_recv().unwrap(), GraphEvent::RunStatusUpdated { .. }));
}

#[test]
fn gatyusha_revision_stale_propagation_capability_checkpoint_and_missing_skills() {
    let mut store = GraphStore::open_in_memory().expect("open store");
    let mut rx = store.enable_event_stream(32);

    let run = RunRecord::new(
        "http://127.0.0.1:9000",
        "Verify Gatyusha stale propagation",
        RunMode::ClusterSrc,
        "master_worker",
    )
    .with_id("run_gatyusha");
    store.create_run(&run).expect("create run");

    let n_root = GraphNode::new(&run.id, NodeType::Verdict, "Root JWT Claim", "Initial claim")
        .with_id("root_1")
        .with_verdict(&Verdict::Confirmed {
            confidence: 0.9,
            source: JudgeSource::HardGate,
            summary: "Initial confirmed".to_string(),
            evidence_path: "artifacts/root.log".to_string(),
        });
    let n_cap = GraphNode::new(
        &run.id,
        NodeType::Capability,
        "Obtained User JWT",
        "Bearer token for /api/user",
    )
    .with_id("cap_1");
    let n_child_hyp = GraphNode::new(
        &run.id,
        NodeType::Hypothesis,
        "Escalate to admin using User JWT",
        "Test IDOR on /api/admin",
    )
    .with_id("hyp_child");
    let n_leaf = GraphNode::new(
        &run.id,
        NodeType::Verdict,
        "Downstream Admin Verdict",
        "Depended on root JWT",
    )
    .with_id("leaf_verdict")
    .with_verdict(&Verdict::Confirmed {
        confidence: 0.88,
        source: JudgeSource::OfflineLocal,
        summary: "Derived admin access".to_string(),
        evidence_path: "artifacts/leaf.log".to_string(),
    });

    for n in [&n_root, &n_cap, &n_child_hyp, &n_leaf] {
        store.insert_node(n).expect("insert node");
    }
    store
        .insert_edge(&GraphEdge::new(
            &run.id,
            &n_root.id,
            &n_cap.id,
            EdgeRelation::Produces,
        ))
        .unwrap();
    store
        .insert_edge(&GraphEdge::new(
            &run.id,
            &n_cap.id,
            &n_child_hyp.id,
            EdgeRelation::BranchesTo,
        ))
        .unwrap();
    store
        .insert_edge(&GraphEdge::new(
            &run.id,
            &n_child_hyp.id,
            &n_leaf.id,
            EdgeRelation::JudgedBy,
        ))
        .unwrap();

    // Before revision: both root_1 and leaf_verdict are confirmed, capability checkpoint has cap_1.
    assert_eq!(store.list_confirmed_nodes(&run.id).unwrap().len(), 2);
    let cp_before = store.build_checkpoint(&run.id).unwrap();
    assert_eq!(cp_before.capabilities.len(), 1);
    assert_eq!(cp_before.active_hypotheses.len(), 1);

    // Revise root_1 to Rejected -> downstream cap_1, hyp_child, leaf_verdict become stale!
    let stale_ids = store
        .revise_node_and_propagate(
            &n_root.id,
            &Verdict::Rejected {
                reason: "Token turned out to be mock static string".to_string(),
            },
            "Token invalidation",
        )
        .expect("revise and propagate");
    assert_eq!(stale_ids.len(), 3);
    assert!(stale_ids.contains(&"cap_1".to_string()));
    assert!(stale_ids.contains(&"hyp_child".to_string()));
    assert!(stale_ids.contains(&"leaf_verdict".to_string()));

    let reloaded_root = store.get_node(&n_root.id).unwrap();
    assert_eq!(reloaded_root.revision, 2);
    assert!(!reloaded_root.is_stale);
    assert_eq!(reloaded_root.verdict_status, Some(VerdictStatus::Rejected));

    let reloaded_leaf = store.get_node(&n_leaf.id).unwrap();
    assert!(reloaded_leaf.is_stale);
    assert_eq!(reloaded_leaf.revision, 2);
    assert!(reloaded_leaf
        .stale_reason
        .as_deref()
        .is_some_and(|r| r.contains("root_1")));

    // Stale confirmed nodes are excluded from list_confirmed_nodes!
    assert!(store.list_confirmed_nodes(&run.id).unwrap().is_empty());
    assert_eq!(store.list_stale_nodes(&run.id).unwrap().len(), 3);

    // Event stream includes NodeRevisedStale.
    let mut saw_stale_event = false;
    while let Ok(ev) = rx.try_recv() {
        if let GraphEvent::NodeRevisedStale {
            root_node_id,
            new_revision,
            stale_node_ids,
            ..
        } = ev
        {
            assert_eq!(root_node_id, "root_1");
            assert_eq!(new_revision, 2);
            assert_eq!(stale_node_ids.len(), 3);
            saw_stale_event = true;
        }
    }
    assert!(saw_stale_event);

    // Missing skill hit tracking.
    store
        .record_missing_skill("xxe-oob-blind", &run.id)
        .unwrap();
    store
        .record_missing_skill("xxe-oob-blind", &run.id)
        .unwrap();
    let missing = store.list_missing_skills().unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].name, "xxe-oob-blind");
    assert_eq!(missing[0].hit_count, 2);
}

#[test]
fn run_pin_rename_reorder_and_delete_cascade() {
    let store = GraphStore::open_in_memory().expect("open store");
    let r1 = RunRecord::new("http://a.local", "Goal A", RunMode::OfflineSolo, "p1").with_id("r1");
    let r2 = RunRecord::new("http://b.local", "Goal B", RunMode::OfflineSolo, "p1").with_id("r2");
    let r3 = RunRecord::new("http://c.local", "Goal C", RunMode::OfflineSolo, "p1").with_id("r3");
    store.create_run(&r1).unwrap();
    store.create_run(&r2).unwrap();
    store.create_run(&r3).unwrap();

    // Add child nodes/edges to r2 to verify cascade delete
    let n1 = GraphNode::new("r2", NodeType::Hypothesis, "H", "Sum").with_id("n1");
    let n2 = GraphNode::new("r2", NodeType::Action, "A", "Act").with_id("n2");
    store.insert_node(&n1).unwrap();
    store.insert_node(&n2).unwrap();
    store
        .insert_edge(&GraphEdge::new("r2", "n1", "n2", EdgeRelation::Derives))
        .unwrap();

    store.rename_run("r1", "Renamed Task 1").unwrap();
    store.set_run_pinned("r3", true).unwrap();
    store
        .reorder_runs(&["r2".to_string(), "r1".to_string(), "r3".to_string()])
        .unwrap();

    let runs = store.list_runs().unwrap();
    assert_eq!(runs.len(), 3);
    // Pinned r3 always comes first even with higher sort_order
    assert_eq!(runs[0].id, "r3");
    assert!(runs[0].pinned);
    assert_eq!(runs[1].id, "r2");
    assert_eq!(runs[2].id, "r1");
    assert_eq!(runs[2].title.as_deref(), Some("Renamed Task 1"));

    store.delete_run("r2").unwrap();
    let after_del = store.list_runs().unwrap();
    assert_eq!(after_del.len(), 2);
    assert!(!after_del.iter().any(|r| r.id == "r2"));
}

#[test]
fn v05_graph_anchored_lossless_compaction_preserves_confirmed_and_capabilities() {
    let store = GraphStore::open_in_memory().expect("open store");
    let run = RunRecord::new(
        "http://127.0.0.1:8080",
        "Deep multi-step audit",
        RunMode::OfflineSolo,
        "offline_solo",
    )
    .with_id("run_compact_v05");
    store.create_run(&run).expect("create run");

    let verbose_blob = "Nmap raw banner line & failed payload attempt ".repeat(120);
    for i in 0..18 {
        let node = GraphNode::new(
            &run.id,
            if i % 2 == 0 {
                NodeType::Action
            } else {
                NodeType::Evidence
            },
            format!("Probe step #{i}"),
            format!("Step {i}: {verbose_blob}"),
        )
        .with_id(format!("probe_{i}"));
        store.insert_node(&node).unwrap();
    }

    let confirmed = GraphNode::new(
        &run.id,
        NodeType::Verdict,
        "Confirmed SQLi on /search?q=",
        "Baseline 200 (148B) vs Attack 500 (412B) deterministic SQL syntax diff.",
    )
    .with_id("verdict_confirmed_sqli")
    .with_verdict(&Verdict::Confirmed {
        confidence: 0.99,
        source: JudgeSource::HardGate,
        summary: "Confirmed SQLi".to_string(),
        evidence_path: "artifacts/run_compact_v05/sqli_diff.json".to_string(),
    });
    store.insert_node(&confirmed).unwrap();

    let cap = GraphNode::new(
        &run.id,
        NodeType::Capability,
        "Capability: JWT:admin",
        "Captured admin bearer token from /api/token.",
    )
    .with_id("cap_jwt_admin")
    .with_evidence_path("artifacts/run_compact_v05/jwt.txt");
    store.insert_node(&cap).unwrap();

    let recent1 = GraphNode::new(
        &run.id,
        NodeType::Hypothesis,
        "Check SSRF on /api/fetch",
        "Recent active hypothesis",
    )
    .with_id("recent_hyp_1");
    let recent2 = GraphNode::new(
        &run.id,
        NodeType::MicroTask,
        "Probe /api/fetch?url=",
        "Recent micro-task",
    )
    .with_id("recent_task_2");
    store.insert_node(&recent1).unwrap();
    store.insert_node(&recent2).unwrap();

    let max_ctx = 262_144;
    let before = store
        .estimate_run_context_usage(&run.id, max_ctx)
        .expect("estimate before");
    assert!(before.used_tokens > 25_000);
    assert_eq!(before.compaction_count, 0);

    let anchor = store
        .compact_run_context(&run.id, max_ctx, 2)
        .expect("compact run context");
    assert!(anchor.after_tokens < anchor.before_tokens);
    assert!(
        (anchor.after_tokens as f32 / max_ctx as f32) < 0.15,
        "expected compacted context < 15% of max_ctx, got {} / {}",
        anchor.after_tokens,
        max_ctx
    );
    assert_eq!(anchor.folded_node_ids.len(), 18);
    assert!(anchor
        .preserved_confirmed_ids
        .contains(&"verdict_confirmed_sqli".to_string()));
    assert!(anchor
        .preserved_capability_ids
        .contains(&"cap_jwt_admin".to_string()));
    assert_eq!(
        anchor.retained_recent_ids,
        vec!["recent_hyp_1".to_string(), "recent_task_2".to_string()]
    );
    assert!(anchor.anchor_markdown.contains("Confirmed SQLi on /search?q="));
    assert!(anchor
        .anchor_markdown
        .contains("artifacts/run_compact_v05/sqli_diff.json"));
    assert!(anchor.anchor_markdown.contains("Capability: JWT:admin"));

    // All SQLite graph nodes remain intact (100% lossless).
    assert_eq!(store.list_nodes(&run.id).unwrap().len(), 22);

    let after = store
        .estimate_run_context_usage(&run.id, max_ctx)
        .expect("estimate after");
    assert_eq!(after.compaction_count, 1);
    assert_eq!(after.used_tokens, anchor.after_tokens);
    assert!(after.usage_ratio < 0.15);
}

#[test]
fn v051_chat_messages_roundtrip_and_delete_cascade() {
    let store = GraphStore::open_in_memory().expect("open store");
    let run = RunRecord::new("chat", "Multi-turn conversation", RunMode::OfflineSolo, "mock")
        .with_id("run_chat_v051");
    store.create_run(&run).expect("create run");

    let u1 = ChatMessageRecord::new(&run.id, "user", "你好，请自我介绍一下");
    let mut a1 = ChatMessageRecord::new(&run.id, "assistant", "你好！我是 Handler 安全智能体。");
    a1.thinking = Some("思考用户问候，直接自然回复".to_string());
    a1.steps_json = Some("[{\"id\":\"s1\",\"kind\":\"bash\",\"title\":\"pwd\",\"detail\":\"ok\"}]".to_string());
    a1.model_used = Some("mock/reasoner".to_string());
    a1.elapsed_ms = Some(350);

    store.insert_chat_message(&u1).expect("insert user msg");
    store.insert_chat_message(&a1).expect("insert assistant msg");

    let msgs = store.list_chat_messages(&run.id).expect("list chat messages");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].role, "user");
    assert_eq!(msgs[0].content, "你好，请自我介绍一下");
    assert_eq!(msgs[1].role, "assistant");
    assert_eq!(msgs[1].thinking.as_deref(), Some("思考用户问候，直接自然回复"));
    assert_eq!(msgs[1].model_used.as_deref(), Some("mock/reasoner"));
    assert_eq!(msgs[1].elapsed_ms, Some(350));

    store.delete_run(&run.id).expect("delete run cascades chat messages");
    assert!(store.list_chat_messages(&run.id).unwrap().is_empty());
}

#[test]
fn v051_chat_messages_context_usage_and_compaction() {
    let store = GraphStore::open_in_memory().expect("open store");
    let run = RunRecord::new("chat", "Context tracking for chat", RunMode::OfflineSolo, "mock")
        .with_id("run_chat_ctx_v051");
    store.create_run(&run).expect("create run");

    let verbose_block = "Detailed reconnaissance analysis and code walkthrough context. ".repeat(80);
    for i in 0..8 {
        let u = ChatMessageRecord::new(&run.id, "user", format!("Turn {i}: inspect target & notes"));
        let mut a = ChatMessageRecord::new(
            &run.id,
            "assistant",
            format!("Answer {i}: {verbose_block}"),
        );
        a.thinking = Some(format!("Thinking step {i}: {}", "reasoning ".repeat(30)));
        a.steps_json = Some(
            serde_json::json!({
                "version": 2,
                "elapsed_ms": 250,
                "entries": [{
                    "kind": "step_group",
                    "group_id": format!("g_{i}"),
                    "category": "command",
                    "label": "执行命令",
                    "items": [{
                        "id": format!("call_{i}"),
                        "kind": "bash",
                        "title": "执行命令: ls -la",
                        "detail": "workspace listing",
                        "status": "done",
                        "output_preview": "file_a.txt\nfile_b.txt"
                    }]
                }]
            })
            .to_string(),
        );
        store.insert_chat_message(&u).unwrap();
        store.insert_chat_message(&a).unwrap();
    }

    let max_ctx = 131_072;
    let before = store
        .estimate_run_context_usage(&run.id, max_ctx)
        .expect("estimate before");
    assert!(before.used_tokens > 8_000, "expected chat tokens > 8000, got {}", before.used_tokens);
    assert!(before.main_model_tokens > 0);
    assert!(before.mcp_tokens > 0);
    assert!(before.usage_ratio > 0.0);

    let anchor = store
        .compact_run_context(&run.id, max_ctx, 2)
        .expect("compact chat run");
    assert!(anchor.after_tokens < anchor.before_tokens);
    assert!(anchor.anchor_markdown.contains("Folded Conversation Turns"));
    assert_eq!(anchor.folded_node_ids.len(), 12);
    assert_eq!(anchor.retained_recent_ids.len(), 4);

    let after = store
        .estimate_run_context_usage(&run.id, max_ctx)
        .expect("estimate after");
    assert_eq!(after.used_tokens, anchor.after_tokens);
    assert_eq!(after.compaction_count, 1);
}

#[test]
fn v051_three_tier_memory_active_vs_cumulative_tokens_and_trace_drawer() {
    let store = GraphStore::open_in_memory().expect("open store");
    let run = RunRecord::new(
        "http://192.168.1.110:18080",
        "Three-tier memory verification",
        RunMode::OfflineSolo,
        "solo",
    )
    .with_id("run_mem_v051");
    store.create_run(&run).unwrap();

    // L2 CoreStateBlock capped <= 2000 tokens
    let mut block = CoreStateBlock::new(&run.id, "http://192.168.1.110:18080");
    block.phase = "surface_discovery".to_string();
    block.capabilities.push("cookie:admin=1".to_string());
    block.dead_ends.push("GET /robots.txt -> 404".to_string());
    for i in 0..40 {
        block.confirmed_anchors.push(StateAnchor {
            node_id: format!("anc_{i}"),
            title: format!("Anchor {i}"),
            summary: "Observed deterministic response differential ".repeat(4),
            evidence_path: Some(format!("artifacts/a_{i}.log")),
        });
    }
    let rendered = block.render_prompt_markdown();
    assert!(rendered.chars().count() <= 6_000);
    store.upsert_core_state_block(&block).unwrap();
    let loaded_block = store.get_core_state_block(&run.id).unwrap().unwrap();
    assert_eq!(loaded_block.phase, "surface_discovery");

    // L1 session_messages: large spilled tool output should NOT inflate active mcp_tokens
    let huge_tool_dump = "RAW_TOOL_LOG_LINE_".repeat(5_000); // ~90KB
    for i in 0..6 {
        store
            .append_session_message(&SessionMessageRecord::new(
                &run.id,
                "user",
                format!("Turn {i}: probe endpoint /api/v{i}"),
            ))
            .unwrap();
        store
            .append_session_message(&SessionMessageRecord::new(
                &run.id,
                "tool",
                huge_tool_dump.clone(),
            ))
            .unwrap();
        store
            .append_session_message(&SessionMessageRecord::new(
                &run.id,
                "assistant",
                format!("Analyzed turn {i}: proceeding to next surface."),
            ))
            .unwrap();
    }

    let before = store.estimate_run_context_usage(&run.id, 131_072).unwrap();
    // Active mcp_tokens must stay bounded (6 * <=256 = <=1536), never 199K!
    assert!(
        before.mcp_tokens <= 2_000,
        "active mcp_tokens inflated to {}",
        before.mcp_tokens
    );
    assert!(
        before.cumulative_tokens > before.used_tokens * 5,
        "expected cumulative_tokens ({}) >> active used_tokens ({})",
        before.cumulative_tokens,
        before.used_tokens
    );

    let anchor = store.compact_run_context(&run.id, 131_072, 2).unwrap();
    let after = store.estimate_run_context_usage(&run.id, 131_072).unwrap();
    assert_eq!(after.used_tokens, anchor.after_tokens);
    assert!(after.folded_message_count > 0);
    assert!(after.active_message_count < before.active_message_count);

    // L3 AgentMailbox post & poll
    let amsg = AgentMessageRecord::new(
        &run.id,
        "scout-1",
        "commander",
        "finding",
        r#"{"title":"Found /api/source","evidence":"artifacts/src.log"}"#,
    );
    store.post_agent_message(&amsg).unwrap();
    let polled = store.poll_agent_messages(&run.id, "commander", true).unwrap();
    assert_eq!(polled.len(), 1);
    assert_eq!(polled[0].kind, "finding");
    assert!(store
        .poll_agent_messages(&run.id, "commander", true)
        .unwrap()
        .is_empty());

    // Node execution_trace attachment & cascade delete
    let hyp = GraphNode::new(&run.id, NodeType::Hypothesis, "Root Hyp", "Test").with_id("hyp_tr");
    store.insert_node(&hyp).unwrap();
    store
        .append_node_execution_trace(
            "hyp_tr",
            serde_json::json!({"command": "curl -sI http://127.0.0.1", "exit_code": 0, "total_bytes": 4096}),
        )
        .unwrap();
    let reloaded = store.get_node("hyp_tr").unwrap();
    assert!(reloaded
        .metadata_json
        .as_deref()
        .is_some_and(|m| m.contains("execution_trace")));

    store.delete_run(&run.id).unwrap();
    assert!(store.get_core_state_block(&run.id).unwrap().is_none());
    assert!(store
        .list_session_messages(&run.id, true)
        .unwrap()
        .is_empty());
    assert!(store.list_agent_messages(&run.id).unwrap().is_empty());
}

#[test]
fn v061_six_dim_session_state_capabilities_steps_and_tdg_roundtrip() {
    use handler_core::{
        CapabilityKind, EdgeRelation, ExecutionStepRecord, GraphEdge, GraphNode, NodeType,
        RunMode, RunRecord, SessionCapabilityRecord, SessionModelState, StepKind, VerdictStatus,
    };

    let store = GraphStore::open_in_memory().unwrap();
    let mut run = RunRecord::new(
        "http://ctf.local:8080",
        "Capture flag via LFI + JWT sign",
        RunMode::OfflineSolo,
        "deepseek-chat",
    );
    run.model_id = Some("deepseek-chat".to_string());
    run.subagent_model_id = Some("web_auditor".to_string());
    run.effort = Some("high".to_string());
    run.context_tier = Some("256K".to_string());
    run.execution_mode = Some("master_worker".to_string());
    run.jev_guard_mode = Some("jev_auto_judge".to_string());
    store.create_run(&run).unwrap();

    let fetched = store.get_run(&run.id).unwrap();
    assert_eq!(fetched.model_id.as_deref(), Some("deepseek-chat"));
    assert_eq!(fetched.jev_guard_mode.as_deref(), Some("jev_auto_judge"));

    // Update partial 6-dim parameters (preserving unset fields via COALESCE)
    store
        .update_run_session_params(
            &run.id,
            &SessionModelState {
                jev_guard_mode: Some("turbo".to_string()),
                effort: Some("xhigh".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    let updated = store.get_run(&run.id).unwrap();
    assert_eq!(updated.jev_guard_mode.as_deref(), Some("turbo"));
    assert_eq!(updated.effort.as_deref(), Some("xhigh"));
    assert_eq!(updated.model_id.as_deref(), Some("deepseek-chat"));

    // Capabilities Backpack dedup + Checkpoint inheritance
    let mut cap = SessionCapabilityRecord::new(
        &run.id,
        CapabilityKind::Credential,
        "admin:123456",
        r#"{"detail":"login creds"}"#,
        "artifacts/login.txt",
    );
    cap.verified_by_jev = true;
    let saved_cap = store.upsert_session_capability(&cap).unwrap();
    let dup = store.upsert_session_capability(&cap).unwrap();
    assert_eq!(saved_cap.id, dup.id);
    let caps = store.list_session_capabilities(&run.id).unwrap();
    assert_eq!(caps.len(), 1);

    // Multi-hop TDG causal nodes (`Surface -> Capability -> Finding`)
    let n_surf = GraphNode::new(&run.id, NodeType::Surface, "Discovered /download", "LFI surface");
    let mut n_find = GraphNode::new(&run.id, NodeType::Finding, "Confirmed Flag", "flag{test_ok}")
        .with_evidence_path("artifacts/flag.txt")
        .with_parent_nodes(vec![n_surf.id.clone()])
        .with_capability_id(saved_cap.id.clone());
    n_find.verdict_status = Some(VerdictStatus::Confirmed);
    store.insert_node(&n_surf).unwrap();
    store.insert_node(&n_find).unwrap();
    store
        .insert_edge(&GraphEdge::new(
            &run.id,
            &n_surf.id,
            &n_find.id,
            EdgeRelation::Unlocks,
        ))
        .unwrap();

    let reloaded_find = store.get_node(&n_find.id).unwrap();
    assert_eq!(reloaded_find.parent_node_ids, vec![n_surf.id.clone()]);
    assert_eq!(reloaded_find.capability_id.as_deref(), Some(saved_cap.id.as_str()));

    let cp = store.build_checkpoint(&run.id).unwrap();
    assert!(cp.capabilities.iter().any(|c| c.title.contains("admin:123456")));

    // Monotonic global_seq Execution Steps
    let seq1 = store.next_execution_step_seq(&run.id).unwrap();
    assert_eq!(seq1, 1);
    store
        .upsert_execution_step(&ExecutionStepRecord {
            id: "step_1".to_string(),
            run_id: run.id.clone(),
            global_seq: seq1,
            phase: "recon".to_string(),
            step_kind: StepKind::Recon,
            title: "Fingerprint /download".to_string(),
            detail: "HTTP 200".to_string(),
            status: "done".to_string(),
            evidence_path: Some("artifacts/recon.txt".to_string()),
            node_id: Some(n_surf.id.clone()),
            elapsed_ms: Some(42),
            exit_code: Some(0),
            termination_reason: None,
            created_at: chrono::Utc::now().to_rfc3339(),
        })
        .unwrap();
    let seq2 = store.next_execution_step_seq(&run.id).unwrap();
    assert_eq!(seq2, 2);
    let steps = store.list_execution_steps(&run.id).unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].step_kind, StepKind::Recon);
}

#[test]
fn v064_skill_registry_state_mcp_v2_and_call_logs_roundtrip() {
    use handler_store::McpServerV2Record;
    use std::collections::BTreeMap;

    let store = GraphStore::open_in_memory().unwrap();

    // 1. Builtin skill uninstall blacklist + audit state
    store
        .mark_skill_uninstalled("sqli-boolean-time-gate", true)
        .unwrap();
    let uninstalled = store.list_uninstalled_builtin_slugs().unwrap();
    assert_eq!(uninstalled, vec!["sqli-boolean-time-gate".to_string()]);

    store
        .set_skill_audit_state(
            "demo-skills-sh",
            "skills_sh",
            "warn",
            Some("脚本包含环境变量读取"),
        )
        .unwrap();
    let rec = store.get_skill_registry_state("demo-skills-sh").unwrap().unwrap();
    assert_eq!(rec.audit_status, "warn");
    assert!(rec.installed);
    assert!(rec.enabled);

    // Re-enabling clears uninstalled_builtin
    store
        .set_skill_enabled_state("sqli-boolean-time-gate", "builtin", true)
        .unwrap();
    assert!(store.list_uninstalled_builtin_slugs().unwrap().is_empty());

    // 2. Default builtin MCPs (cve, kb, docker, kali-mcp 15-tool bus) + custom discover MCP + agent auth matrix
    let seeded = store.seed_default_builtin_mcps().unwrap();
    assert_eq!(seeded, 4);
    assert_eq!(store.seed_default_builtin_mcps().unwrap(), 0);
    let kali_seeded = store.get_mcp_server_v2("kali-mcp").unwrap().expect("kali-mcp default builtin");
    assert!(kali_seeded.enabled);
    assert_eq!(kali_seeded.last_tool_count, 15);

    let custom = McpServerV2Record {
        id: "trivy-mcp".to_string(),
        name: "trivy-mcp".to_string(),
        source: "discover".to_string(),
        transport: "stdio".to_string(),
        command_or_url: "trivy".to_string(),
        args: vec!["mcp".to_string()],
        env: BTreeMap::new(),
        enabled: true,
        host_app_path: Some("/usr/local/bin/trivy".to_string()),
        allowed_agents: vec!["claude".to_string(), "codex".to_string()],
        last_probe_status: Some("ok".to_string()),
        last_tool_count: 4,
        last_tools: vec!["trivy_scan_fs".to_string(), "trivy_scan_image".to_string()],
        notes: "Container scanner".to_string(),
        startup_timeout_secs: 90,
        docker_image: Some("aquasec/trivy:latest".to_string()),
        runtime_mode: "native".to_string(),
        updated_at: 0,
    };
    store.upsert_mcp_server_v2(&custom).unwrap();
    store
        .set_mcp_server_v2_allowed_agents("trivy-mcp", &["grok".to_string()])
        .unwrap();
    let loaded = store.get_mcp_server_v2("trivy-mcp").unwrap().unwrap();
    assert_eq!(loaded.allowed_agents, vec!["grok".to_string()]);
    assert_eq!(loaded.last_tools, vec!["trivy_scan_fs".to_string(), "trivy_scan_image".to_string()]);
    store
        .update_mcp_server_v2_probe_with_tools("trivy-mcp", "ok", &["t1".to_string(), "t2".to_string(), "t3".to_string()])
        .unwrap();
    let refreshed = store.get_mcp_server_v2("trivy-mcp").unwrap().unwrap();
    assert_eq!(refreshed.last_tool_count, 3);
    assert_eq!(refreshed.last_tools.len(), 3);

    // 3. MCP call logs & 7-day summary
    store
        .record_mcp_call_log("cve", "cve_lookup", "claude", 120, true, None)
        .unwrap();
    store
        .record_mcp_call_log("cve", "cve_search", "grok", 240, false, Some("timeout"))
        .unwrap();
    let stats = store.summarize_mcp_call_logs(0).unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].server_id, "cve");
    assert_eq!(stats[0].total_calls, 2);
    assert_eq!(stats[0].failed_calls, 1);
    assert_eq!(stats[0].last_error.as_deref(), Some("timeout"));
    assert_eq!(store.list_mcp_call_logs(0, 10).unwrap().len(), 2);
}

#[test]
fn update_node_content_persists_title_summary_metadata_and_parents() {
    let store = GraphStore::open_in_memory().expect("open in-memory store");
    let run = RunRecord::new("target.bin", "Analyze binary", RunMode::OfflineSolo, "default")
        .with_id("run_canvas_update");
    store.create_run(&run).expect("create run");

    let n = GraphNode::new(&run.id, NodeType::Surface, "sub_4015A0", "Initial placeholder")
        .with_id("node_fn_1");
    store.insert_node(&n).expect("insert node");

    let meta = r#"{"canvas_meta":{"kind":"entity","original_name":"sub_4015A0","semantic_name":"rc4_crypt","address":"0x4015a0"}}"#;
    let parents = vec!["root_1".to_string()];
    let updated = store
        .update_node_content(
            "node_fn_1",
            Some("rc4_crypt (sub_4015A0)"),
            Some("Modified RC4 stream cipher"),
            Some(meta),
            Some(&parents),
        )
        .expect("update_node_content");

    assert_eq!(updated.title, "rc4_crypt (sub_4015A0)");
    assert_eq!(updated.summary, "Modified RC4 stream cipher");
    assert_eq!(updated.metadata_json.as_deref(), Some(meta));
    assert_eq!(updated.parent_node_ids, parents);

    let reloaded = store.get_node("node_fn_1").expect("reload node");
    assert_eq!(reloaded.title, "rc4_crypt (sub_4015A0)");
    assert_eq!(reloaded.metadata_json.as_deref(), Some(meta));
    assert_eq!(reloaded.parent_node_ids, vec!["root_1".to_string()]);
}
