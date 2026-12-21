//! How fast a validator earns vote credits, against its own recent past.
//!
//! `vote_stalled` asks whether credits advance at all and `vote_lag` asks how
//! far the last vote is behind the tip. Neither sees a validator whose votes
//! arrive, but late: on 2026-12-20 mind-main was moved onto a network path with
//! bad routing, kept its last vote within a handful of slots of the cluster,
//! and earned 35% fewer credits for seventeen hours with every check healthy.
//!
//! Under Alpenglow the credits a vote account earns have two parts. One is a
//! steady stream for the votes it lands, proportional to its stake: five
//! mainnet validators between 65k and 160k SOL all earned the same amount per
//! staked SOL to within 1%. The other is a lump for each of its own leader
//! slots, larger than an hour of the first for a small validator. So the rate
//! is measured per slot and per staked SOL, which makes a stake change at an
//! epoch boundary invisible, and a cycle in which the validator led is left
//! out, which leaves the steady part alone. What remains is flat for a healthy
//! validator, and the check compares its median over the last few minutes
//! with its median over the hours before.
//!
//! No formula for what the rate should be is assumed, and nothing is fetched
//! that the cycle does not already have. The price is that a move in what the
//! whole cluster earns looks like a move in this validator: over thirty days
//! of mainnet history the largest of those was 18% for half an hour, which is
//! why the default warning threshold sits above it.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Duration;

/// A sample over fewer slots than this is mostly the offset between the two
/// calls it was read with, so the reading is held until more have passed.
const MIN_SLOTS: u64 = 30;

/// A gap this long between readings is a restart or a blind spell, not a
/// cycle, and what was earned across it says nothing about the rate now.
const MAX_GAP_SLOTS: u64 = 3_000;

/// The baseline keeps one sample per this long. It is persisted every cycle,
/// and a median over hours does not need every minute of them.
const BASELINE_EVERY: Duration = Duration::from_secs(300);

/// Fewer recent samples than this is not a measurement.
pub const MIN_RECENT_SAMPLES: usize = 5;

/// Baseline samples required before the check has an opinion: half an hour.
pub const MIN_BASELINE_SAMPLES: usize = 6;

const LAMPORTS_PER_SOL: f64 = 1_000_000_000.0;

/// What one endpoint reported for the validator this cycle. The slot and the
/// credits must come from the same endpoint, so that the pair is consistent
/// however far that endpoint is behind the others.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Reading {
    pub slot: u64,
    pub credits: u64,
    pub stake_lamports: u64,
    /// Leader slots so far this epoch, when block production was reported.
    pub leader_slots: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// The span the recent median is taken over.
    pub window: Duration,
    /// The span the baseline median is taken over, ending where `window` begins.
    pub baseline: Duration,
    /// A drop of at least this much stops the baseline from learning.
    pub freeze_drop_percent: f64,
    /// Accept a lower rate as the new normal after this long. Zero is never.
    pub rebaseline_after: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Assessment {
    /// Not enough history yet to say what normal is.
    Warming { have: usize, need: usize },
    /// Too few recent samples to measure: the validator is not earning, or it
    /// led in nearly every cycle. Other checks own the first; the second
    /// cannot be judged this way.
    Idle,
    Measured {
        /// Credits per slot per staked SOL, median over the window.
        recent: f64,
        baseline: f64,
        /// How far `recent` is below `baseline`. Negative when above it.
        drop_percent: f64,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Last {
    slot: u64,
    credits: u64,
    leader_slots: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreditRateHistory {
    last: Option<Last>,
    /// `(unix_seconds, credits per slot per staked SOL)`, oldest first.
    recent: VecDeque<(u64, f64)>,
    baseline: VecDeque<(u64, f64)>,
    /// Since when the rate has been below the freeze threshold.
    degraded_since: Option<u64>,
}

fn median(samples: &VecDeque<(u64, f64)>) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut v: Vec<f64> = samples.iter().map(|(_, r)| *r).collect();
    v.sort_by(|a, b| a.total_cmp(b));
    let mid = v.len() / 2;
    Some(if v.len() % 2 == 1 { v[mid] } else { (v[mid - 1] + v[mid]) / 2.0 })
}

impl CreditRateHistory {
    /// The medians behind the last assessment, for the metrics page.
    pub fn rates(&self) -> (Option<f64>, Option<f64>) {
        let recent = (self.recent.len() >= MIN_RECENT_SAMPLES).then(|| median(&self.recent)).flatten();
        let baseline =
            (self.baseline.len() >= MIN_BASELINE_SAMPLES).then(|| median(&self.baseline)).flatten();
        (recent, baseline)
    }

    /// Take this cycle's reading, or `None` when no endpoint had one, and say
    /// how the rate compares with the baseline.
    pub fn observe(&mut self, now_unix: u64, reading: Option<Reading>, p: &Params) -> Assessment {
        if let Some(r) = reading {
            if let Some(rate) = self.sample(r) {
                self.recent.push_back((now_unix, rate));
            }
        }
        self.age(now_unix, p);
        let assessment = self.assess();
        self.track_degradation(now_unix, &assessment, p);
        assessment
    }

    /// The rate since the previous reading, when the two make a fair sample.
    fn sample(&mut self, r: Reading) -> Option<f64> {
        let cur = Last { slot: r.slot, credits: r.credits, leader_slots: r.leader_slots };
        let Some(prev) = self.last else {
            self.last = Some(cur);
            return None;
        };
        if r.slot <= prev.slot || r.credits < prev.credits {
            // An endpoint behind the one read last cycle: wait for the chain
            // to pass the earlier reading. Far behind it is no lag but a
            // cluster restart resuming from an older slot, so start again.
            if prev.slot.saturating_sub(r.slot) > MAX_GAP_SLOTS {
                self.last = Some(cur);
            }
            return None;
        }
        let slots = r.slot - prev.slot;
        if slots < MIN_SLOTS {
            return None;
        }
        self.last = Some(cur);
        if slots > MAX_GAP_SLOTS {
            return None;
        }
        let earned = r.credits - prev.credits;
        // Earning nothing is `vote_stalled`'s to report, and a validator that
        // is down must not drag this median to zero and page a second time.
        if earned == 0 || r.stake_lamports == 0 {
            return None;
        }
        // It led since the last reading, so the leader lump is in `earned`.
        // The counter restarts each epoch; that also reads as a change, and
        // costs one sample a day.
        if let (Some(a), Some(b)) = (prev.leader_slots, r.leader_slots) {
            if a != b {
                return None;
            }
        }
        Some(earned as f64 / slots as f64 / (r.stake_lamports as f64 / LAMPORTS_PER_SOL))
    }

    /// Move samples that have left the window into the baseline, unless the
    /// rate is degraded: a baseline that learned from a bad spell would call
    /// it normal a few hours in, and the alert would clear on its own.
    fn age(&mut self, now_unix: u64, p: &Params) {
        let cutoff = now_unix.saturating_sub(p.window.as_secs());
        while self.recent.front().is_some_and(|(t, _)| *t < cutoff) {
            let Some(sample) = self.recent.pop_front() else { break };
            if self.degraded_since.is_some() {
                continue;
            }
            let due = self
                .baseline
                .back()
                .is_none_or(|(t, _)| sample.0 >= t + BASELINE_EVERY.as_secs());
            if due {
                self.baseline.push_back(sample);
                // Bounded by count, not by age: a frozen baseline is the only
                // record of what normal was, and must neither expire while
                // the rate is degraded nor vanish in one step when it recovers.
                let keep = ((p.baseline.as_secs() / BASELINE_EVERY.as_secs()) as usize)
                    .max(MIN_BASELINE_SAMPLES);
                while self.baseline.len() > keep {
                    self.baseline.pop_front();
                }
            }
        }
    }

    fn assess(&self) -> Assessment {
        if self.baseline.len() < MIN_BASELINE_SAMPLES {
            return Assessment::Warming { have: self.baseline.len(), need: MIN_BASELINE_SAMPLES };
        }
        if self.recent.len() < MIN_RECENT_SAMPLES {
            return Assessment::Idle;
        }
        match (median(&self.recent), median(&self.baseline)) {
            (Some(recent), Some(baseline)) if baseline > 0.0 => Assessment::Measured {
                recent,
                baseline,
                drop_percent: (1.0 - recent / baseline) * 100.0,
            },
            _ => Assessment::Idle,
        }
    }

    fn track_degradation(&mut self, now_unix: u64, a: &Assessment, p: &Params) {
        match a {
            Assessment::Measured { drop_percent, .. } if *drop_percent >= p.freeze_drop_percent => {
                let since = *self.degraded_since.get_or_insert(now_unix);
                let limit = p.rebaseline_after.as_secs();
                if limit > 0 && now_unix.saturating_sub(since) >= limit {
                    // It has been reported for this long and nothing changed.
                    // Whatever the cause, this is the rate now; holding the
                    // old baseline would alert for ever.
                    self.baseline.clear();
                    self.degraded_since = None;
                }
            }
            Assessment::Measured { .. } => self.degraded_since = None,
            // Not measurable is not recovered: a validator that goes down
            // in the middle of a bad spell comes back to the same baseline.
            Assessment::Idle | Assessment::Warming { .. } => {}
        }
    }

    /// Forget everything. A cluster restart rolls slots and credits back.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    #[cfg(test)]
    pub fn baseline_len(&self) -> usize {
        self.baseline.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOL: u64 = 1_000_000_000;
    const STAKE: u64 = 73_000 * SOL;
    /// 300 slots a minute at 200ms.
    const SLOTS: u64 = 300;

    fn params() -> Params {
        Params {
            window: Duration::from_secs(15 * 60),
            baseline: Duration::from_secs(6 * 3600),
            freeze_drop_percent: 20.0,
            rebaseline_after: Duration::from_secs(24 * 3600),
        }
    }

    /// A validator observed once a minute.
    struct Sim {
        h: CreditRateHistory,
        now: u64,
        slot: u64,
        credits: u64,
        stake: u64,
        leader_slots: u64,
        last: Assessment,
    }

    impl Sim {
        fn new() -> Self {
            Sim {
                h: CreditRateHistory::default(),
                now: 1_800_000_000,
                slot: 480_000_000,
                credits: 600_000_000_000,
                stake: STAKE,
                leader_slots: 0,
                last: Assessment::Idle,
            }
        }

        /// Run `minutes` cycles earning `per_slot_per_sol` credits.
        fn run(&mut self, minutes: u64, per_slot_per_sol: f64) -> Assessment {
            for _ in 0..minutes {
                self.step(per_slot_per_sol, 0);
            }
            self.last
        }

        fn step(&mut self, per_slot_per_sol: f64, leader_lump: u64) {
            self.now += 60;
            self.slot += SLOTS;
            let stake_sol = self.stake as f64 / SOL as f64;
            self.credits += (per_slot_per_sol * SLOTS as f64 * stake_sol) as u64 + leader_lump;
            if leader_lump > 0 {
                self.leader_slots += 4;
            }
            let reading = Reading {
                slot: self.slot,
                credits: self.credits,
                stake_lamports: self.stake,
                leader_slots: Some(self.leader_slots),
            };
            self.last = self.h.observe(self.now, Some(reading), &params());
        }

        fn drop_percent(&self) -> f64 {
            match self.last {
                Assessment::Measured { drop_percent, .. } => drop_percent,
                other => panic!("not measured: {other:?}"),
            }
        }
    }

    /// The rate mind-main earned per slot per staked SOL before the incident.
    const NORMAL: f64 = 0.165;

    #[test]
    fn it_has_no_opinion_until_there_is_a_baseline() {
        let mut s = Sim::new();
        assert!(matches!(s.run(20, NORMAL), Assessment::Warming { .. }));
        // The window, then half an hour of baseline at one sample per five minutes.
        assert!(matches!(s.run(30, NORMAL), Assessment::Measured { .. }));
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
    }

    /// 2026-12-20: mind-main's rate fell 35% and stayed there.
    #[test]
    fn a_drop_in_the_rate_is_measured_within_the_window() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.run(7, NORMAL * 0.65);
        assert!(s.drop_percent() < 1.0, "a minority of low samples must not move the median");
        s.run(2, NORMAL * 0.65);
        assert!((s.drop_percent() - 35.0).abs() < 1.0, "{}", s.drop_percent());
    }

    /// The incident lasted seventeen hours. A baseline that kept learning
    /// would have been made of the degraded rate after three, and the alert
    /// would have resolved while nothing had been fixed.
    #[test]
    fn a_long_drop_does_not_become_the_baseline() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.run(17 * 60, NORMAL * 0.65);
        assert!((s.drop_percent() - 35.0).abs() < 1.0, "{}", s.drop_percent());
        s.run(20, NORMAL);
        assert!(s.drop_percent().abs() < 1.0, "{}", s.drop_percent());
    }

    #[test]
    fn a_drop_nobody_fixed_is_accepted_after_the_limit() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.run(24 * 60 + 15, NORMAL * 0.65);
        assert!(matches!(s.last, Assessment::Warming { .. }), "{:?}", s.last);
        s.run(60, NORMAL * 0.65);
        assert!(s.drop_percent().abs() < 1.0, "{}", s.drop_percent());
    }

    #[test]
    fn with_no_limit_a_drop_is_never_accepted() {
        let mut s = Sim::new();
        let p = Params { rebaseline_after: Duration::ZERO, ..params() };
        s.run(120, NORMAL);
        for _ in 0..(3 * 24 * 60) {
            s.now += 60;
            s.slot += SLOTS;
            s.credits += (NORMAL * 0.65 * SLOTS as f64 * 73_000.0) as u64;
            let r = Reading { slot: s.slot, credits: s.credits, stake_lamports: STAKE, leader_slots: Some(0) };
            s.last = s.h.observe(s.now, Some(r), &p);
        }
        assert!((s.drop_percent() - 35.0).abs() < 1.0, "{}", s.drop_percent());
    }

    /// A leader lump is larger than an hour of the steady rate for a validator
    /// this size. Counted, it would swamp any drop.
    #[test]
    fn cycles_in_which_the_validator_led_are_left_out() {
        let mut s = Sim::new();
        for minute in 0..180 {
            let lump = if minute % 3 == 0 { 286_000_000 } else { 0 };
            s.step(NORMAL, lump);
        }
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
        let (recent, _) = s.h.rates();
        assert!((recent.unwrap() - NORMAL).abs() < 0.001, "{recent:?}");
    }

    /// Without block production there is nothing to exclude by, and the
    /// median has to carry it: a lump in one cycle of ten is an outlier.
    #[test]
    fn a_leader_lump_that_cannot_be_excluded_does_not_move_the_median() {
        let mut h = CreditRateHistory::default();
        let (mut now, mut slot, mut credits) = (1_800_000_000u64, 480_000_000u64, 1u64 << 40);
        let mut last = Assessment::Idle;
        for minute in 0..180 {
            now += 60;
            slot += SLOTS;
            credits += (NORMAL * SLOTS as f64 * 73_000.0) as u64;
            if minute % 10 == 0 {
                credits += 286_000_000;
            }
            let r = Reading { slot, credits, stake_lamports: STAKE, leader_slots: None };
            last = h.observe(now, Some(r), &params());
        }
        let Assessment::Measured { drop_percent, .. } = last else { panic!("{last:?}") };
        assert!(drop_percent.abs() < 0.5, "{drop_percent}");
    }

    /// Stake moves at an epoch boundary and what the validator earns moves
    /// with it. That is not a change in how well it votes.
    #[test]
    fn a_change_of_stake_is_not_a_change_of_rate() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.stake = STAKE / 2;
        s.run(30, NORMAL);
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
    }

    /// A restart: nothing earned for ten minutes, then normal again. The
    /// zero cycles are `vote_stalled`'s; here they must read as no
    /// measurement, not as a rate of zero that pages again after the restart.
    #[test]
    fn earning_nothing_is_not_measured_as_a_low_rate() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.run(8, 0.0);
        assert!(s.drop_percent().abs() < 0.5, "the window still holds earlier samples: {:?}", s.last);
        s.run(8, 0.0);
        assert_eq!(s.last, Assessment::Idle);
        s.run(6, NORMAL);
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
    }

    #[test]
    fn a_missing_reading_changes_nothing() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        let before = s.drop_percent();
        s.now += 60;
        s.slot += SLOTS;
        s.credits += (NORMAL * SLOTS as f64 * 73_000.0) as u64;
        let a = s.h.observe(s.now, None, &params());
        assert!(matches!(a, Assessment::Measured { drop_percent, .. } if (drop_percent - before).abs() < 0.5));
        s.run(5, NORMAL);
        assert!(s.drop_percent().abs() < 0.5, "the skipped cycle is averaged over, not lost");
    }

    /// Blind for an hour: the credits earned meanwhile are real, but they are
    /// not a sample of the rate now.
    #[test]
    fn a_long_gap_between_readings_is_not_a_sample() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.now += 3600;
        s.slot += 60 * SLOTS;
        s.credits += 1;
        let r = Reading { slot: s.slot, credits: s.credits, stake_lamports: STAKE, leader_slots: Some(0) };
        assert_eq!(s.h.observe(s.now, Some(r), &params()), Assessment::Idle);
        s.run(6, NORMAL);
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
    }

    /// Two endpoints a few slots apart take turns being the one read.
    #[test]
    fn an_endpoint_behind_the_last_one_read_does_not_make_a_sample() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        let behind = Reading {
            slot: s.slot - 5,
            credits: s.credits - 1_000,
            stake_lamports: STAKE,
            leader_slots: Some(0),
        };
        let a = s.h.observe(s.now + 1, Some(behind), &params());
        assert!(matches!(a, Assessment::Measured { .. }));
        s.run(5, NORMAL);
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
    }

    #[test]
    fn a_cluster_restart_starts_the_reading_again() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.slot -= 50_000;
        s.credits -= 10_000_000_000;
        s.run(10, NORMAL);
        assert!(s.drop_percent().abs() < 0.5, "{}", s.drop_percent());
    }

    #[test]
    fn the_baseline_is_thinned_and_bounded() {
        let mut s = Sim::new();
        s.run(12 * 60, NORMAL);
        // Six hours at one sample per five minutes.
        assert_eq!(s.h.baseline_len(), 72);
    }

    #[test]
    fn it_survives_a_round_trip_through_json() {
        let mut s = Sim::new();
        s.run(120, NORMAL);
        s.run(30, NORMAL * 0.65);
        let json = serde_json::to_string(&s.h).unwrap();
        s.h = serde_json::from_str(&json).unwrap();
        s.run(1, NORMAL * 0.65);
        assert!((s.drop_percent() - 35.0).abs() < 1.0, "{}", s.drop_percent());
    }
}
