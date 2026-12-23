//! Offline signing and address timings. See the README for the matching build flags.
use bdk_shrincs_walkthrough::signer::benchmarks;

fn main() {
    let mut args = std::env::args().skip(1);
    let depth = match args.next().as_deref() {
        Some("--hashstone") if args.next().is_none() => return benchmarks::hashstone_signing(),
        None | Some("255") => 255,
        Some("31") => 31,
        _ => usage(),
    };
    let full = match args.next().as_deref() {
        None => false,
        Some("--full") => true,
        _ => usage(),
    };
    if args.next().is_some() {
        usage();
    }
    benchmarks::run(depth, full);
}

fn usage() -> ! {
    eprintln!("Usage: benchmarks [31|255] [--full] or benchmarks --hashstone");
    std::process::exit(2);
}
