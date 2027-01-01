//! The transition prototype as one test: honest chain, cut-through, kernel features, coinbase,
//! theft and inflation attempts, wallet rules, pruning and fast sync, restore, type-2 claims,
//! migration of legacy outputs. Experiments have their own tests.
#[test]
fn all_checks_pass() {
    let (pass, fail) = switchmode::run_all();
    assert_eq!(fail, 0, "{fail} checks failed");
    assert!(pass >= 102, "only {pass} checks ran");
}
