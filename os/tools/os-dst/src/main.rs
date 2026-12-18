use os_dst::{Artifacts, Coverage, DEFAULT_STEPS, run_seed};

fn main() {
    let mut single_seed: Option<u64> = None;
    let mut num_seeds: u64 = 30;
    let mut steps: usize = DEFAULT_STEPS;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--seed" => {
                single_seed = Some(args.next().expect("--seed value").parse().expect("u64"));
            }
            "--seeds" => {
                num_seeds = args.next().expect("--seeds value").parse().expect("u64");
            }
            "--steps" => {
                steps = args.next().expect("--steps value").parse().expect("usize");
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    let artifacts = Artifacts::load().expect("load precompiled Pulley .cwasm artifacts");
    if let Some(seed) = single_seed {
        let cov = run_seed(seed, steps, &artifacts)
            .unwrap_or_else(|e| panic!("DST seed {seed} FAILED: {e}"));
        println!("DST seed={seed} PASS: {cov:?}");
        return;
    }

    let mut total = Coverage::default();
    for seed in 1..=num_seeds {
        let cov = run_seed(seed, steps, &artifacts)
            .unwrap_or_else(|e| panic!("DST seed {seed} FAILED: {e}"));
        total.merge(&cov);
    }
    if num_seeds >= 20 {
        total.assert_minimums(num_seeds as usize / 2);
    }
    println!("DST {num_seeds} seeds PASS: {total:?}");
}
