use handler_bench::{render_benchmark_markdown, run_all_micro_benchmarks};

#[tokio::test]
async fn v065_five_offline_micro_benchmarks_meet_all_release_gates() {
    let report = run_all_micro_benchmarks()
        .await
        .expect("run 5 offline micro-benchmarks");

    let md = render_benchmark_markdown(&report);
    assert!(md.contains("Handler v0.6.5"));
    assert_eq!(report.cases.len(), 5);
    assert!(
        report.cases.iter().all(|c| c.passed),
        "all 5 micro-benchmarks must pass JEV hash-bound verification"
    );
    assert!(
        report.pass_rate_delta_pp >= 10.0,
        "pass rate improvement must be >= +10pp, got {:.1}pp",
        report.pass_rate_delta_pp
    );
    assert!(
        report.latency_reduction_pct >= 10.0,
        "median latency reduction must be >= 10%, got {:.1}%",
        report.latency_reduction_pct
    );
    assert!(
        report.harness_token_reduction_pct >= 25.0,
        "HarnessTax token reduction must be >= 25%, got {:.1}%",
        report.harness_token_reduction_pct
    );
    assert!(
        report.frontier_cost_reduction_pct >= 40.0,
        "legion frontier cost reduction must be >= 40%, got {:.1}%",
        report.frontier_cost_reduction_pct
    );
    assert_eq!(
        report.hallucination_rate_pct, 0.0,
        "hallucination / false-positive rate must be 0%"
    );
    assert!(report.all_v065_gates_passed);
    println!("\n{md}");
}
