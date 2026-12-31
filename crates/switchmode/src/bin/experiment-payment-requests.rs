//! Runs the payment-request experiment's checks and exits non-zero on a failure.
fn main() {
    let (pass, fail) = switchmode::experiments::payment_requests::run();
    eprintln!("{pass} passed, {fail} failed");
    if fail > 0 { std::process::exit(1); }
}
