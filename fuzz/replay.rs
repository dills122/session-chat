//! Stable replay of bounded, synthetic scenario inputs.
use std::{collections::HashSet, env, ffi::OsStr, fs, hash::Hash, io::Read};

pub fn seeds(hex: &str) -> Vec<Vec<u8>> {
    hex.lines()
        .map(|line| {
            assert!(!line.is_empty() && line.len().is_multiple_of(2));
            (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

pub fn compare<T: Hash + Eq, R: IntoIterator<Item = T>>(limit: usize, check: fn(&[u8]) -> R) {
    let replay = |dir: &OsStr| {
        let mut outcomes = HashSet::new();
        let mut count = 0;
        for entry in fs::read_dir(dir).unwrap() {
            count += 1;
            let entry = entry.unwrap();
            assert!(count <= 4096 && entry.file_type().unwrap().is_file());
            let mut bytes = Vec::new();
            fs::File::open(entry.path())
                .unwrap()
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)
                .unwrap();
            assert!(bytes.len() <= limit);
            outcomes.extend(check(&bytes));
        }
        assert!(count > 0);
        (count, outcomes)
    };
    let (count, outcomes) = replay(&env::var_os("SCENARIO_CORPUS").unwrap());
    println!("units={count} outcomes={}", outcomes.len());
    if let Some(dir) = env::var_os("SCENARIO_SEEDED_CORPUS") {
        let (_, seeded) = replay(&dir);
        println!(
            "shared_outcomes={} seeded_only={} empty_only={}",
            seeded.intersection(&outcomes).count(),
            seeded.difference(&outcomes).count(),
            outcomes.difference(&seeded).count()
        );
    }
}
