//! Runs every check of the prototype, prints one line per check, and exits non-zero on a failure.
fn main() {
    let (pass, fail) = switchmode::run_all();
    eprintln!("{pass} passed, {fail} failed");
    if fail > 0 { std::process::exit(1); }
}
