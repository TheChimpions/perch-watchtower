//! The credit rate check against what actually happened.
//!
//! `fixtures/mind-main-2026-12-20.csv` is mind-main's vote credits, the
//! cluster slot and its leader slots, one row a minute, as its own perch
//! exported them from 12:00 UTC on 2026-12-20. At about 22:30 the validator
//! was moved onto a network path with bad routing; it was moved back at about
//! 14:35 the next day. No check fired in between.

use perch::creditrate::{Assessment, CreditRateHistory, Params, Reading};
use std::time::Duration;

const FIXTURE: &str = include_str!("fixtures/mind-main-2026-12-20.csv");

/// mind-main's activated stake through both epochs the fixture spans.
const STAKE_LAMPORTS: u64 = 73_487_000_000_000;

/// 2026-12-20 22:30 UTC and 2026-12-21 14:35 UTC.
const MOVED: u64 = 1_797_805_800;
const MOVED_BACK: u64 = 1_797_863_700;

/// The defaults in `[checks.vote_credit_rate]`.
const WARN: f64 = 20.0;
const PAGE: f64 = 30.0;

fn params() -> Params {
    Params {
        window: Duration::from_secs(15 * 60),
        baseline: Duration::from_secs(6 * 3600),
        freeze_drop_percent: WARN,
        rebaseline_after: Duration::from_secs(24 * 3600),
    }
}

/// `(unix, drop_percent)` for every cycle the rate could be measured.
fn replay() -> Vec<(u64, f64)> {
    let mut history = CreditRateHistory::default();
    let mut out = Vec::new();
    for line in FIXTURE.lines().skip(1) {
        let f: Vec<u64> = line.split(',').map(|v| v.parse().expect("a number")).collect();
        let reading = Reading {
            slot: f[1],
            credits: f[2],
            stake_lamports: STAKE_LAMPORTS,
            leader_slots: Some(f[3]),
        };
        if let Assessment::Measured { drop_percent, .. } = history.observe(f[0], Some(reading), &params()) {
            out.push((f[0], drop_percent));
        }
    }
    out
}

#[test]
fn it_is_quiet_for_the_ten_hours_before() {
    let measured = replay();
    let before: Vec<_> = measured.iter().filter(|(t, _)| *t < MOVED).collect();
    assert!(before.len() > 500, "only {} measured cycles before the incident", before.len());
    let worst = before.iter().map(|(_, d)| *d).fold(f64::MIN, f64::max);
    assert!(worst < WARN / 2.0, "a healthy validator read {worst:.1}% down");
}

#[test]
fn it_pages_within_twenty_minutes_of_the_move() {
    let measured = replay();
    let (at, _) = measured
        .iter()
        .find(|(t, d)| *t >= MOVED && *d >= PAGE)
        .expect("the drop is never measured past the paging threshold");
    assert!(at - MOVED <= 20 * 60, "first measured {} minutes in", (at - MOVED) / 60);
}

/// Seventeen hours. A baseline that learned from the bad spell would have
/// resolved this long before anyone fixed it.
#[test]
fn it_stays_unhealthy_until_the_validator_is_moved_back() {
    let measured = replay();
    let during: Vec<f64> = measured
        .iter()
        .filter(|(t, _)| *t >= MOVED + 20 * 60 && *t < MOVED_BACK)
        .map(|(_, d)| *d)
        .collect();
    assert!(during.len() > 800, "only {} measured cycles during the incident", during.len());
    let below_warn = during.iter().filter(|d| **d < WARN).count();
    assert_eq!(below_warn, 0, "{below_warn} cycles would have cleared the alert");
    let mut sorted = during.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = sorted[sorted.len() / 2];
    assert!((33.0..38.0).contains(&median), "median drop {median:.1}%");
}

/// The drop sat near 35%, with the odd cycle under the paging threshold. The
/// page resolves after three healthy cycles in a row (`clear_after`), so it
/// must never have been given them, or it would have resolved and fired again.
#[test]
fn the_page_does_not_flap_while_the_drop_lasts() {
    let measured = replay();
    let (mut run, mut longest) = (0u32, 0u32);
    for (_, d) in measured.iter().filter(|(t, _)| *t >= MOVED + 20 * 60 && *t < MOVED_BACK) {
        run = if *d < PAGE { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    assert!(longest < 3, "{longest} cycles in a row under the paging threshold");
}

#[test]
fn it_recovers_once_the_validator_is_moved_back() {
    let measured = replay();
    let (at, last) = *measured.last().expect("something measured");
    assert!(at > MOVED_BACK, "the fixture ends before the recovery");
    assert!(last < WARN / 2.0, "still {last:.1}% down at the end");
}
