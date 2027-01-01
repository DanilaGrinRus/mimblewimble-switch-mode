#[test]
fn payment_requests_experiment() {
    let (pass, fail) = switchmode::experiments::payment_requests::run();
    assert_eq!(fail, 0, "{fail} checks failed");
    assert!(pass >= 18, "only {pass} checks ran");
}
