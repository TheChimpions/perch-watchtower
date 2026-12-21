//! Check evaluation.
//!
//! Each check produces a verdict *per endpoint*, and those are folded by
//! `verdict::aggregate`, so a check can only fire on corroborated evidence.
//! A check that cannot be evaluated returns `Unknown`, never `Healthy` --
//! reporting "fine" on absent data would silently mask a real outage.

use crate::{
    config::{CheckConfig, Config, Severity},
    fillrate::{rate_per_hour, FillHistory, Projection},
    node_exporter::HostSnapshot,
    peer::{PeerHealth, PeerStatus},
    snapshot::{lamports_to_sol, Snapshot, ValidatorObservation},
    verdict::{aggregate, Tally, Verdict},
};
use std::{collections::HashMap, time::Duration};

#[derive(Debug, Clone)]
pub struct CheckOutcome {
    /// Stable key. Per-validator checks are keyed per validator so one
    /// validator's incident cannot reset another's timer.
    pub id: String,
    pub title: String,
    pub cfg: CheckConfig,
    pub verdict: Verdict,
    pub tally: Tally,
    /// This check is Unknown for a bounded, self-resolving reason -- it is
    /// accumulating the history it needs, not failing to observe anything.
    ///
    /// Starvation detection must skip these. A check that warms up for 45
    /// minutes would otherwise always trip a 30-minute "cannot be evaluated"
    /// alarm, which is a false positive guaranteed on every fresh install.
    pub warming_up: bool,
    /// The validator this check ultimately concerns, when it is not the check's
    /// own subject. A disk check on the host running `chimps-1` is owned by
    /// `chimps-1`, which is what lets a full disk explain the delinquency it
    /// causes instead of paging twice for one event.
    pub owner: Option<String>,
}

/// Cross-cycle progress counters, used for the "is it actually advancing?"
/// checks. Always the *maximum* across endpoints: a lagging or stale endpoint
/// can then never manufacture a false stall, it can only fail to improve on
/// what a healthier endpoint already reported.
#[derive(Debug, Default)]
pub struct Progress {
    validator_credits: HashMap<String, u64>,
    cluster_slot: Option<u64>,
    /// JPool bond headroom over the security requirement, per identity, in
    /// lamports, so the bond warning can say how long is left.
    bond_history: HashMap<String, crate::fillrate::FillHistory>,
    /// Vote credit rate history per identity, for `vote_credit_rate`.
    credit_rates: HashMap<String, crate::creditrate::CreditRateHistory>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// "18 hours", "3 days": how long a runway is.
fn runway_text(d: Duration) -> String {
    let hours = d.as_secs_f64() / 3600.0;
    if hours < 48.0 {
        format!("{hours:.0} hours")
    } else {
        format!("{:.0} days", hours / 24.0)
    }
}

/// Bond headroom moves in steps: one claim an epoch (about a day), and jumps
/// when the pool's stake changes. An hour between samples is plenty, a week
/// smooths several claims into one rate, and two days is the least that
/// contains more than one claim to fit a slope through.
const BOND_SAMPLE_EVERY: Duration = Duration::from_secs(3600);
const BOND_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);
const BOND_MIN_SPAN: Duration = Duration::from_secs(48 * 3600);
const BOND_MIN_SAMPLES: usize = 24;

impl Progress {
    /// Export the high-water marks for persistence. Losing these across a
    /// restart would reset every stall baseline, blinding the progress checks
    /// for a cycle.
    pub fn export(&self) -> (HashMap<String, u64>, Option<u64>) {
        (self.validator_credits.clone(), self.cluster_slot)
    }

    pub fn import(&mut self, validator_credits: HashMap<String, u64>, cluster_slot: Option<u64>) {
        self.validator_credits = validator_credits;
        self.cluster_slot = cluster_slot;
    }

    /// Forget the slot and vote-credit high-water marks. A cluster restart
    /// resumes from an earlier slot than the highest one seen before the halt,
    /// and credits roll back with it; holding the old marks would report a
    /// stall until the new chain overtook the abandoned fork.
    pub fn rebaseline_after_cluster_restart(&mut self) {
        self.cluster_slot = None;
        self.validator_credits.clear();
        self.credit_rates.clear();
    }

    pub fn export_credit_rates(&self) -> HashMap<String, crate::creditrate::CreditRateHistory> {
        self.credit_rates.clone()
    }

    pub fn import_credit_rates(&mut self, h: HashMap<String, crate::creditrate::CreditRateHistory>) {
        self.credit_rates = h;
    }

    /// Identity -> `(recent, baseline)` credits per slot per staked SOL, where
    /// each has enough samples behind it.
    pub fn credit_rates(&self) -> HashMap<String, (Option<f64>, Option<f64>)> {
        self.credit_rates.iter().map(|(id, h)| (id.clone(), h.rates())).collect()
    }

    pub fn export_bond_history(&self) -> HashMap<String, crate::fillrate::FillHistory> {
        self.bond_history.clone()
    }

    pub fn import_bond_history(&mut self, h: HashMap<String, crate::fillrate::FillHistory>) {
        self.bond_history = h;
    }

    fn record_bond_headroom(&mut self, identity: &str, now_unix: u64, headroom: u64) {
        self.bond_history.entry(identity.to_string()).or_default().record(
            now_unix,
            headroom,
            BOND_SAMPLE_EVERY,
            BOND_WINDOW,
        );
    }

    fn bond_trend(&self, identity: &str) -> Option<crate::fillrate::Projection> {
        self.bond_history
            .get(identity)
            .map(|h| h.project(BOND_MIN_SPAN, BOND_MIN_SAMPLES))
    }

    /// Returns the verdict for "did this counter advance", and records the new
    /// high-water mark. `None` observed means we had no definite reading.
    /// Largest backwards step still attributable to a lagging endpoint.
    ///
    /// An endpoint behind by a whole epoch sees at most one epoch of credits
    /// fewer: 432,000 slots, generously 16 credits each. Anything beyond that
    /// is not lag, so treating it as one would be how a poisoned baseline
    /// becomes a permanent false alarm.
    const MAX_LAG_REGRESSION: u64 = 16 * 432_000;

    fn advance(previous: Option<u64>, observed: Option<u64>, what: &str) -> (Verdict, Option<u64>) {
        let Some(observed) = observed else {
            return (
                Verdict::unknown(format!("no endpoint reported {what}")),
                previous,
            );
        };
        let Some(previous) = previous else {
            // First reading establishes the baseline; nothing to compare against.
            return (
                Verdict::unknown(format!("establishing {what} baseline")),
                Some(observed),
            );
        };
        if observed > previous {
            return (Verdict::Healthy, Some(observed));
        }
        if previous.saturating_sub(observed) > Self::MAX_LAG_REGRESSION {
            // Small regressions are endpoint lag, and the arm below correctly
            // refuses to lower the mark for them. A drop this large cannot be
            // lag: the counter was redefined, or a bad reading poisoned the
            // baseline. Holding the old mark would report a stall that can
            // never clear -- which is what one `u64::MAX` reading did to every
            // testnet box, persisted across restarts. Re-baseline instead.
            return (
                Verdict::unknown(format!(
                    "{what} went backwards ({previous} -> {observed}); re-establishing baseline"
                )),
                Some(observed),
            );
        }
        (
            Verdict::unhealthy(format!("{what} has not advanced past {previous}")),
            Some(previous),
        )
    }
}

/// The validator's credits, and the slot, stake and leader slots that go with
/// them, from the one endpoint that has seen the most. Taken together from a
/// single endpoint so the credits and the slot describe the same moment; the
/// highest across endpoints of each would pair one endpoint's credits with
/// another's slot.
fn credit_reading(
    snapshots: &[Snapshot],
    stale: &HashMap<String, u64>,
    identity: &str,
) -> Option<crate::creditrate::Reading> {
    snapshots
        .iter()
        .filter(|s| !stale.contains_key(&s.endpoint))
        .filter_map(|s| {
            let info = s.validators.get(identity)?.info()?;
            let credits = info.total_credits();
            // Zero is a vote account with no credit history, not a reading.
            (credits > 0).then_some(())?;
            Some(crate::creditrate::Reading {
                slot: s.epoch_info.as_ref()?.absolute_slot,
                credits,
                stake_lamports: info.activated_stake,
                leader_slots: s.block_production.get(identity).map(|b| b.leader_slots),
            })
        })
        .max_by_key(|r| (r.credits, r.slot))
}

/// The two bands of `vote_credit_rate`, which never overlap: a drop past the
/// paging threshold is the critical check's alone.
fn credit_rate_outcomes(
    who: &str,
    cr: &crate::config::VoteCreditRateCheckConfig,
    assessment: crate::creditrate::Assessment,
) -> Vec<CheckOutcome> {
    use crate::creditrate::Assessment;
    let window = humantime::format_duration(cr.window);
    [
        ("critical", cr.page_drop_percent, None, cr.base.severity),
        ("warn", cr.warn_drop_percent, Some(cr.page_drop_percent), Severity::Notify),
    ]
    .into_iter()
    .map(|(suffix, floor, ceiling, severity)| {
        let mut cfg = cr.base.clone();
        cfg.severity = severity;
        let verdict = match assessment {
            Assessment::Warming { have, need } => Verdict::unknown(format!(
                "establishing {who} vote credit rate baseline ({have} of {need} samples)"
            )),
            // Not measurable is not unobservable: the validator is earning
            // nothing, which `vote_stalled` reports, or it leads too often
            // for the steady rate to be told apart.
            Assessment::Idle => Verdict::Healthy,
            Assessment::Measured { recent, baseline, drop_percent } => {
                let above = drop_percent >= floor;
                let below = ceiling.map(|c| drop_percent < c).unwrap_or(true);
                if above && below {
                    Verdict::unhealthy(format!(
                        "{who} is earning {drop_percent:.0}% fewer vote credits than its own \
                         baseline: {recent:.4} per slot per staked SOL over the last {window}, \
                         against {baseline:.4} before (threshold {floor:.0}%). It is voting, but \
                         its votes are arriving late or not being counted; check the network path"
                    ))
                } else {
                    Verdict::Healthy
                }
            }
        };
        let (verdict, tally) = aggregate(&[("derived".into(), verdict)], 1);
        CheckOutcome {
            id: format!("vote_credit_rate_{suffix}:{who}"),
            title: format!("{who} is earning fewer vote credits"),
            cfg,
            warming_up: matches!(&verdict, Verdict::Unknown(r) if r.contains("baseline")),
            verdict,
            tally,
            owner: None,
        }
    })
    .collect()
}

/// Highest definite value any endpoint reported, or `None` if none did.
fn best<F>(snapshots: &[Snapshot], f: F) -> Option<u64>
where
    F: Fn(&Snapshot) -> Option<u64>,
{
    snapshots.iter().filter_map(f).max()
}

/// Endpoints that answered but are too far behind to be trusted this cycle,
/// mapped to how far behind they are.
fn find_stale(snapshots: &[Snapshot], max_lag: u64) -> HashMap<String, u64> {
    let Some(best) = snapshots
        .iter()
        .filter_map(|s| s.epoch_info.as_ref().map(|e| e.absolute_slot))
        .max()
    else {
        return HashMap::new();
    };

    snapshots
        .iter()
        .filter_map(|s| {
            let slot = s.epoch_info.as_ref()?.absolute_slot;
            let lag = best.saturating_sub(slot);
            (lag > max_lag).then(|| (s.endpoint.clone(), lag))
        })
        .collect()
}

fn per_endpoint<F>(
    snapshots: &[Snapshot],
    stale: &HashMap<String, u64>,
    f: F,
) -> Vec<(String, Verdict)>
where
    F: Fn(&Snapshot) -> Verdict,
{
    snapshots
        .iter()
        .map(|s| {
            let verdict = match stale.get(&s.endpoint) {
                // A stale endpoint is not wrong about the validator, it is
                // behind. That is the definition of Unknown.
                Some(lag) => Verdict::unknown(format!(
                    "endpoint is {lag} slots behind the most advanced endpoint this cycle"
                )),
                None => f(s),
            };
            (s.endpoint.clone(), verdict)
        })
        .collect()
}

fn outcome(
    id: String,
    title: String,
    cfg: CheckConfig,
    verdicts: Vec<(String, Verdict)>,
    min_confirmations: usize,
) -> CheckOutcome {
    let (verdict, tally) = aggregate(&verdicts, min_confirmations);
    CheckOutcome {
        id,
        title,
        cfg,
        verdict,
        tally,
        warming_up: false,
        owner: None,
    }
}

/// A check with exactly one source of truth. Disk state comes from the one host
/// that has the disk, so there is nothing to corroborate it against -- but the
/// tri-state rule still holds: a failed scrape is `Unknown`, never `Unhealthy`.
fn single(
    id: String,
    title: String,
    cfg: CheckConfig,
    verdict: Verdict,
    owner: Option<String>,
) -> CheckOutcome {
    let (verdict, tally) = aggregate(&[("host".to_string(), verdict)], 1);
    CheckOutcome {
        id,
        title,
        cfg,
        verdict,
        tally,
        warming_up: false,
        owner,
    }
}

pub fn evaluate(
    snapshots: &[Snapshot],
    config: &Config,
    progress: &mut Progress,
) -> Vec<CheckOutcome> {
    let mut out = Vec::new();
    let mc = config.quorum.min_confirmations;
    let c = &config.checks;
    let stale = find_stale(snapshots, config.quorum.max_endpoint_lag_slots);
    for (endpoint, lag) in &stale {
        tracing::warn!(endpoint = %endpoint, "discarding answers: {lag} slots behind");
    }

    for v in &config.validators {
        let who = v.display().to_string();
        let identity = v.identity.clone();

        if c.vote_delinquent.enabled {
            let id = identity.clone();
            out.push(outcome(
                format!("vote_delinquent:{who}"),
                format!("{who} is delinquent"),
                c.vote_delinquent.clone(),
                per_endpoint(snapshots, &stale, |s| match s.validators.get(&id) {
                    Some(ValidatorObservation::Delinquent(i)) => Verdict::unhealthy(format!(
                        "{who} delinquent, last vote slot {}",
                        i.last_vote
                    )),
                    Some(ValidatorObservation::Voting(_)) => Verdict::Healthy,
                    // Absent is a different failure; this check has no opinion,
                    // and must not report Healthy about a validator it cannot see.
                    Some(ValidatorObservation::Absent) => {
                        Verdict::unknown("not present in vote accounts")
                    }
                    Some(ValidatorObservation::Unknown(v)) => v.clone(),
                    None => Verdict::unknown("not observed"),
                }),
                mc,
            ));
        }

        if c.vote_account_missing.enabled {
            let id = identity.clone();
            out.push(outcome(
                format!("vote_account_missing:{who}"),
                format!("{who} has no vote account"),
                c.vote_account_missing.clone(),
                per_endpoint(snapshots, &stale, |s| match s.validators.get(&id) {
                    Some(ValidatorObservation::Absent) => Verdict::unhealthy(format!(
                        "{who} ({identity}) is in neither the current nor the delinquent \
                         vote account list"
                    )),
                    Some(ValidatorObservation::Voting(_))
                    | Some(ValidatorObservation::Delinquent(_)) => Verdict::Healthy,
                    Some(ValidatorObservation::Unknown(v)) => v.clone(),
                    None => Verdict::unknown("not observed"),
                }),
                mc,
            ));
        }

        if c.vote_lag.base.enabled {
            let id = identity.clone();
            let max_slots = c.vote_lag.max_slots;
            out.push(outcome(
                format!("vote_lag:{who}"),
                format!("{who} last vote is behind the cluster"),
                c.vote_lag.base.clone(),
                per_endpoint(snapshots, &stale, |s| {
                    lag_verdict(s, &id, &who, max_slots, "last vote", |i| i.last_vote)
                }),
                mc,
            ));
        }

        if c.vote_stalled.enabled {
            let observed = best(snapshots, |s| {
                if stale.contains_key(&s.endpoint) {
                    return None;
                }
                s.validators
                    .get(&identity)
                    .and_then(|o| o.info())
                    // Zero means the vote account has no credit history yet;
                    // treat it as no reading rather than a stall at zero.
                    .map(|i| i.total_credits())
                    .filter(|c| *c > 0)
            });
            let previous = progress.validator_credits.get(&identity).copied();
            let (verdict, updated) =
                Progress::advance(previous, observed, &format!("{who} vote credits"));
            if let Some(u) = updated {
                progress.validator_credits.insert(identity.clone(), u);
            }
            // Credits earned inside the current epoch make the alert readable at
            // a glance: "0 this epoch" is a very different story from "stuck at
            // 41,900 after a good epoch".
            let verdict = match (verdict, best(snapshots, |s| {
                if stale.contains_key(&s.endpoint) {
                    return None;
                }
                s.validators
                    .get(&identity)
                    .and_then(|o| o.info())
                    .map(|i| i.current_epoch_credits())
            })) {
                (Verdict::Unhealthy(d), Some(earned)) => {
                    Verdict::unhealthy(format!("{d} ({earned} credits earned this epoch)"))
                }
                (v, _) => v,
            };
            let (verdict, tally) = aggregate(&[("derived".into(), verdict)], 1);
            out.push(CheckOutcome {
                id: format!("vote_stalled:{who}"),
                title: format!("{who} is earning no vote credits"),
                cfg: c.vote_stalled.clone(),
                // "Establishing baseline" is warm-up, not blindness.
                warming_up: matches!(&verdict, Verdict::Unknown(r) if r.contains("baseline")),
                verdict,
                tally,
                owner: None,
            });
        }

        if c.vote_credit_rate.base.enabled {
            let cr = &c.vote_credit_rate;
            let params = crate::creditrate::Params {
                window: cr.window,
                baseline: cr.baseline,
                freeze_drop_percent: cr.warn_drop_percent,
                rebaseline_after: cr.rebaseline_after,
            };
            let assessment = progress.credit_rates.entry(identity.clone()).or_default().observe(
                unix_now(),
                credit_reading(snapshots, &stale, &identity),
                &params,
            );
            out.extend(credit_rate_outcomes(&who, cr, assessment));
        }

        if c.skip_rate.base.enabled {
            let sr = &c.skip_rate;
            let id = identity.clone();
            for (suffix, floor, ceiling, severity) in [
                ("critical", sr.page_percent, None, sr.base.severity),
                ("warn", sr.warn_percent, Some(sr.page_percent), Severity::Notify),
            ] {
                let mut cfg = sr.base.clone();
                cfg.severity = severity;
                let who2 = who.clone();
                let id2 = id.clone();
                let min = sr.min_leader_slots;
                out.push(outcome(
                    format!("skip_rate_{suffix}:{who}"),
                    format!("{who} is skipping leader slots"),
                    cfg,
                    per_endpoint(snapshots, &stale, |s| {
                        let Some(bp) = s.block_production.get(&id2) else {
                            return Verdict::unknown("block production not reported");
                        };
                        // Not yet measurable is not the same as unobservable:
                        // the node answered, it simply has not been asked to
                        // produce blocks yet. Reporting Unknown here would leave
                        // the check frozen for hours early in an epoch and
                        // eventually trip the starvation detector.
                        if bp.leader_slots < min {
                            return Verdict::Healthy;
                        }
                        let pct = bp.skip_percent();
                        let above = pct > floor;
                        let below = ceiling.map(|c| pct <= c).unwrap_or(true);
                        if above && below {
                            Verdict::unhealthy(format!(
                                "{who2} skipped {} of {} leader slots this epoch ({pct:.1}%, threshold {floor:.0}%)",
                                bp.skipped(),
                                bp.leader_slots
                            ))
                        } else {
                            Verdict::Healthy
                        }
                    }),
                    mc,
                ));
            }
        }

        if c.commission_changed.enabled
            && (v.expected_commission_bps().is_some()
                || v.expected_block_revenue_commission_bps.is_some())
        {
            let id = identity.clone();
            let expected = v.expected_commission_bps();
            let expected_block = v.expected_block_revenue_commission_bps;
            out.push(outcome(
                format!("commission_changed:{who}"),
                format!("{who} commission changed unexpectedly"),
                c.commission_changed.clone(),
                per_endpoint(snapshots, &stale, |s| {
                    commission_verdict(&who, s, &id, expected, expected_block)
                }),
                mc,
            ));
        }

        if c.vote_admission.base.enabled {
            let warn_epochs = c.vote_admission.warn_epochs;
            for (suffix, severity) in [
                ("critical", c.vote_admission.base.severity),
                ("warn", Severity::Notify),
            ] {
                let mut cfg = c.vote_admission.base.clone();
                cfg.severity = severity;
                let id = identity.clone();
                let who2 = who.clone();
                let income = income_for(snapshots, &identity);
                out.push(outcome(
                    format!("vote_admission_{suffix}:{who}"),
                    if suffix == "critical" {
                        format!("{who} will be excluded from voting next epoch")
                    } else {
                        format!("{who} vote account needs attention for Alpenglow")
                    },
                    cfg,
                    per_endpoint(snapshots, &stale, |s| {
                        admission_verdict(s, &id, &who2, suffix == "critical", warn_epochs, income)
                    }),
                    mc,
                ));
            }
        }
    }

    out.extend(evaluate_pools(snapshots, config, &stale, progress));

    if c.cluster_stake.base.enabled {
        let min_percent = c.cluster_stake.min_percent;
        out.push(outcome(
            "cluster_stake".into(),
            "Cluster active stake is low".into(),
            c.cluster_stake.base.clone(),
            per_endpoint(snapshots, &stale, |s| match &s.cluster_stake {
                Some(cs) if cs.total == 0 => Verdict::unknown("empty vote account listing"),
                Some(cs) if cs.current_percent() < min_percent => Verdict::unhealthy(format!(
                    "cluster active stake is {:.2}% (floor {min_percent:.2}%); {:.0} SOL of \
                     stake is delinquent",
                    cs.current_percent(),
                    lamports_to_sol(cs.delinquent)
                )),
                Some(_) => Verdict::Healthy,
                None => Verdict::unknown("cluster stake not sampled this cycle"),
            }),
            mc,
        ));
    }

    if c.cluster_stalled.enabled {
        let observed = best(snapshots, |s| s.epoch_info.as_ref().map(|e| e.absolute_slot));
        let (verdict, updated) = Progress::advance(progress.cluster_slot, observed, "cluster slot");
        progress.cluster_slot = updated;
        let (verdict, tally) = aggregate(&[("derived".into(), verdict)], 1);
        out.push(CheckOutcome {
            id: "cluster_stalled".into(),
            title: "Cluster slot is not advancing".into(),
            cfg: c.cluster_stalled.clone(),
            warming_up: matches!(&verdict, Verdict::Unknown(r) if r.contains("baseline")),
            verdict,
            tally,
            owner: None,
        });
    }

    out
}

/// What each validator owes the stake pools delegating to it.
///
/// Only produced where some endpoint may be asked: local nodes never scan the
/// programs, and a check no endpoint can answer would only ever report itself
/// starved. Quorum is capped at the endpoints that can answer, so adding a
/// local node to a two-provider config does not make these unconfirmable.
fn evaluate_pools(
    snapshots: &[Snapshot],
    config: &Config,
    stale: &HashMap<String, u64>,
    progress: &mut Progress,
) -> Vec<CheckOutcome> {
    let remote = config.pool_endpoints();
    let mut out = Vec::new();
    if remote == 0 {
        return out;
    }
    // An endpoint that refused the scan this cycle is not a dissenting or
    // missing vote: it cannot vote at all. Counting it left a two-provider
    // config with one provider that refuses scans needing two confirmations
    // from one source, so these checks could never fire.
    let refused: std::collections::HashSet<&str> = snapshots
        .iter()
        .filter(|s| s.pools_refused)
        .map(|s| s.endpoint.as_str())
        .collect();
    let able = remote.saturating_sub(refused.len()).max(1);
    let mc = config.quorum.min_confirmations.min(able).max(1);
    let per_endpoint = |snapshots: &[Snapshot], stale: &HashMap<String, u64>, f: &dyn Fn(&Snapshot) -> Verdict| {
        per_endpoint(snapshots, stale, f)
            .into_iter()
            .filter(|(e, _)| !refused.contains(e.as_str()))
            .collect::<Vec<_>>()
    };
    let c = &config.checks;

    for v in &config.validators {
        let who = v.display().to_string();
        let id = v.identity.clone();

        if c.vault_invoices.base.enabled {
            let vc = &c.vault_invoices;
            for (suffix, severity) in [("critical", vc.base.severity), ("warn", Severity::Notify)] {
                let mut cfg = vc.base.clone();
                cfg.severity = severity;
                out.push(outcome(
                    format!("vault_invoices_{suffix}:{who}"),
                    format!("{who} has unpaid Vault invoices"),
                    cfg,
                    per_endpoint(snapshots, stale, &|s| match s.vault_invoices.get(&id) {
                        Some(Ok(invoices)) => vault_verdict(invoices, &who, suffix == "critical", vc),
                        Some(Err(e)) => Verdict::unknown(e.clone()),
                        // Not billed without a vote account, so a spare is fine.
                        None if not_voting(s, &id) => Verdict::Healthy,
                        None => Verdict::unknown("Vault invoices not read from this endpoint"),
                    }),
                    mc,
                ));
            }
        }

        if c.jpool_bond.base.enabled {
            let jc = &c.jpool_bond;
            // One reading per cycle feeds the runway: the first endpoint that
            // answered, is not behind, and shows the validator on JPool.
            if let Some(pos) = snapshots
                .iter()
                .filter(|s| !stale.contains_key(&s.endpoint) && !refused.contains(s.endpoint.as_str()))
                .find_map(|s| match s.jpool.get(&id) {
                    Some(Ok(pos)) if !pos.bonds.is_empty() && pos.pool_stake > 0 => Some(pos),
                    _ => None,
                })
            {
                let headroom = pos
                    .bond_lamports()
                    .saturating_sub(pos.security_requirement(jc.security_sol_per_1000));
                progress.record_bond_headroom(&id, unix_now(), headroom);
            }
            let trend = progress.bond_trend(&id);
            for (suffix, severity) in [("critical", jc.base.severity), ("warn", Severity::Notify)] {
                let mut cfg = jc.base.clone();
                cfg.severity = severity;
                out.push(outcome(
                    format!("jpool_bond_{suffix}:{who}"),
                    format!("{who} JPool bond is low"),
                    cfg,
                    per_endpoint(snapshots, stale, &|s| match s.jpool.get(&id) {
                        Some(Ok(pos)) => jpool_verdict(pos, &who, suffix == "critical", jc, trend.as_ref()),
                        Some(Err(e)) => Verdict::unknown(e.clone()),
                        None => Verdict::unknown("JPool bonds not read from this endpoint"),
                    }),
                    mc,
                ));
            }
        }
    }
    out
}

/// Two non-overlapping bands on the count of unpaid invoices, in the vault
/// where the validator is furthest behind.
fn vault_verdict(
    invoices: &[crate::pools::Invoice],
    who: &str,
    critical: bool,
    c: &crate::config::VaultInvoiceCheckConfig,
) -> Verdict {
    let Some(a) = crate::pools::arrears(invoices) else {
        return Verdict::Healthy;
    };
    let n = a.unpaid as u32;
    let fires = if critical {
        n >= c.page_unpaid
    } else {
        n >= c.warn_unpaid && n < c.page_unpaid
    };
    if !fires {
        return Verdict::Healthy;
    }
    let epochs = if a.oldest_epoch == a.newest_epoch {
        format!("epoch {}", a.oldest_epoch)
    } else {
        format!("epochs {}-{}", a.oldest_epoch, a.newest_epoch)
    };
    let removal = c.removal_at;
    let margin = if n >= removal {
        format!("that is at or past the {removal} at which the Vault removes a validator")
    } else {
        // One invoice per epoch, and epoch length changes with slot time, so
        // the margin is stated in epochs rather than a guess at days.
        let left = removal - n;
        let s = if left == 1 { "" } else { "s" };
        format!("the Vault removes a validator at {removal}, {left} more invoice{s} ({left} epoch{s}) away")
    };
    Verdict::unhealthy(format!(
        "{who} has {n} unpaid Vault invoice{} ({epochs}, {:.4} vSOL owed to vault {}); {margin}.",
        if n == 1 { "" } else { "s" },
        lamports_to_sol(a.owed),
        a.vault
    ))
}

/// The validator's JPool bonds, summed as JPool does (SOL plus JSOL at the
/// pool's rate), against the security part of JPool's requirement.
///
/// Two non-overlapping bands. Critical: below the security requirement, which
/// is a floor under JPool's real requirement, so health is certainly below
/// 100% and the delegation is being cut. Warn: under JPool's minimum, or too
/// little headroom above the security requirement for the performance claims
/// that draw on it every epoch.
///
/// Only a validator that is set up on JPool is judged: one with a bond account
/// and stake from the pool. No bond account means it never joined, and no pool
/// stake means JPool is not delegating to it; either way there is nothing to
/// fall short of, so a leftover bond under JPool's minimum is not news.
fn jpool_verdict(
    pos: &crate::pools::JpoolPosition,
    who: &str,
    critical: bool,
    c: &crate::config::JpoolBondCheckConfig,
    trend: Option<&crate::fillrate::Projection>,
) -> Verdict {
    use crate::fillrate::Projection;
    use crate::pools::Asset;
    if pos.bonds.is_empty() || pos.pool_stake == 0 {
        return Verdict::Healthy;
    }
    let bond = pos.bond_lamports();
    let required = pos.security_requirement(c.security_sol_per_1000);
    let (bond_sol, req_sol, stake_sol) =
        (lamports_to_sol(bond), lamports_to_sol(required), lamports_to_sol(pos.pool_stake));
    let short = bond < required;
    let requirement = format!(
        "the {req_sol:.4} SOL security requirement ({} SOL per 1,000 SOL of the {stake_sol:.2} SOL \
         JPool delegates to it)",
        c.security_sol_per_1000
    );

    if critical {
        if !short {
            return Verdict::Healthy;
        }
        let health = bond as f64 / required as f64 * 100.0;
        return Verdict::unhealthy(format!(
            "{who} JPool bond is {bond_sol:.4} SOL, below {requirement}, so bond health is at most \
             {health:.0}%. JPool starts a grace period below 100%, halves the delegation below 80% \
             and suspends it below 50%. Top up with `jbond topup`."
        ));
    }

    if short {
        return Verdict::Healthy;
    }
    let mut reasons = Vec::new();
    if bond_sol < c.warn_sol {
        reasons.push(format!("below JPool's {} SOL minimum bond", c.warn_sol));
    }
    match trend {
        // Measured: warn on how long is left, not on how thin it looks. A bond
        // at 1.05x losing nothing is fine; one at 3x losing it fast is not.
        Some(Projection::Filling { time_to_full, bytes_per_sec }) => {
            if *time_to_full < c.warn_runway {
                reasons.push(format!(
                    "at the rate its headroom over {requirement} has been shrinking (about {:.4} \
                     SOL a day, from claims and changes in pool stake), it falls below in about {}, \
                     and the delegation is cut once it does",
                    bytes_per_sec * 86_400.0 / 1e9,
                    runway_text(*time_to_full)
                ));
            }
        }
        Some(Projection::NotFilling) => {}
        // Not watched long enough to measure: fall back to headroom alone.
        Some(Projection::Insufficient { .. }) | None => {
            if (bond as f64) < required as f64 * c.warn_coverage {
                reasons.push(format!(
                    "only {:.2}x {requirement}; performance claims draw on it every epoch, and the \
                     delegation is cut once it falls below (a runway is measured after two days of \
                     history)",
                    bond as f64 / required as f64
                ));
            }
        }
    }
    if reasons.is_empty() {
        return Verdict::Healthy;
    }
    let parts: Vec<String> = pos
        .bonds
        .iter()
        .map(|b| match b.asset {
            Asset::Sol => format!("{} {:.4} SOL", b.name, lamports_to_sol(b.lamports)),
            Asset::Jsol { tokens } => format!(
                "{} {:.4} JSOL = {:.4} SOL",
                b.name,
                lamports_to_sol(tokens),
                lamports_to_sol(b.lamports)
            ),
        })
        .collect();
    Verdict::unhealthy(format!(
        "{who} JPool bond is {bond_sol:.4} SOL ({}): {}. Top up with `jbond topup`.",
        parts.join(", "),
        reasons.join("; ")
    ))
}

/// Free-space history per filesystem, keyed `"<host>\u{1f}<mountpoint>"`.
#[derive(Debug, Default)]
pub struct DiskHistory {
    fs: HashMap<String, FillHistory>,
    /// The projection computed in the last cycle, kept so metrics can graph
    /// exactly what the alerting logic saw rather than a re-derivation that
    /// might disagree with it.
    projections: HashMap<String, Projection>,
}

/// Split a history key back into `(host, mountpoint)`.
pub fn split_disk_key(key: &str) -> Option<(&str, &str)> {
    key.split_once('\u{1f}')
}

fn disk_key(host: &str, mount: &str) -> String {
    format!("{host}\u{1f}{mount}")
}

impl DiskHistory {
    pub fn export(&self) -> HashMap<String, FillHistory> {
        self.fs.clone()
    }

    pub fn import(&mut self, fs: HashMap<String, FillHistory>) {
        self.fs = fs;
    }

    pub fn projections(&self) -> &HashMap<String, Projection> {
        &self.projections
    }

    /// Mountpoints seen previously on a host. Used to keep reporting checks for
    /// a host whose exporter has gone away -- otherwise its checks would simply
    /// vanish from the outcome list and the starvation detector, which only
    /// looks at checks that exist, would never notice.
    fn known_mounts(&self, host: &str) -> Vec<String> {
        let prefix = format!("{host}\u{1f}");
        self.fs
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
            .collect()
    }
}

/// The smallest sample-to-sample drop in free space treated as a one-off step
/// rather than part of a fill rate. Ten times the typical change is the other
/// half of the test; see `FillHistory::last_step`.
const FILL_STEP_FLOOR: u64 = 10 * 1_073_741_824;

/// Filesystem checks, evaluated from node_exporter scrapes.
pub fn evaluate_disk(
    snapshots: &[HostSnapshot],
    config: &Config,
    history: &mut DiskHistory,
    now_unix: u64,
) -> Vec<CheckOutcome> {
    let mut out = Vec::new();
    let c = &config.checks;

    for snap in snapshots {
        let host_cfg = config.hosts.iter().find(|h| h.name == snap.host);
        let owner = host_cfg.and_then(|h| h.validator.clone());

        // Configured mountpoints, each either reported or missing. Without a
        // configured list every reported filesystem is watched, and none can
        // be missing.
        if c.disk_missing.enabled {
            for mount in host_cfg.map(|h| h.mountpoints.as_slice()).unwrap_or(&[]) {
                let where_ = format!("{} {mount}", snap.host);
                let verdict = match &snap.error {
                    Some(err) if err != crate::node_exporter::NOTHING_MATCHED => {
                        Verdict::unknown(format!("node_exporter unreachable: {err}"))
                    }
                    _ if snap.filesystems.values().any(|fs| &fs.mountpoint == mount) => Verdict::Healthy,
                    _ => Verdict::unhealthy(format!(
                        "{where_} is not mounted: node_exporter reports no filesystem there, so anything \
                         writing to {mount} is filling the filesystem underneath it"
                    )),
                };
                out.push(single(
                    format!("disk_missing:{where_}"),
                    format!("{where_} is not mounted"),
                    c.disk_missing.clone(),
                    verdict,
                    owner.clone(),
                ));
            }
        }

        if let Some(err) = &snap.error {
            // Unknown for every filesystem we used to be able to see, so a
            // permanently-down exporter is eventually reported as starved
            // rather than silently dropping off the list.
            let mut mounts = history.known_mounts(&snap.host);
            mounts.sort();
            for mount in mounts {
                for (kind, cfg) in disk_check_kinds(c) {
                    out.push(single(
                        format!("{kind}:{} {mount}", snap.host),
                        format!("{} {mount}", snap.host),
                        cfg,
                        Verdict::unknown(format!("node_exporter unreachable: {err}")),
                        owner.clone(),
                    ));
                }
            }
            continue;
        }

        let mut mounts: Vec<_> = snap.filesystems.values().collect();
        mounts.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));

        for fs in mounts {
            let where_ = format!("{} {}", snap.host, fs.mountpoint);

            if c.disk_readonly.enabled {
                out.push(single(
                    format!("disk_readonly:{where_}"),
                    format!("{where_} is read-only"),
                    c.disk_readonly.clone(),
                    if fs.readonly {
                        Verdict::unhealthy(format!(
                            "{where_} ({}) has been remounted read-only, which is how a failing disk usually presents",
                            fs.device
                        ))
                    } else {
                        Verdict::Healthy
                    },
                    owner.clone(),
                ));
            }

            if c.disk_space.base.enabled {
                let avail = fs.avail_gb();
                let size = fs.size_gb();
                for (suffix, floor, ceiling, severity) in [
                    (
                        "critical",
                        c.disk_space.page_free_gb,
                        None,
                        c.disk_space.base.severity,
                    ),
                    (
                        "warn",
                        c.disk_space.warn_free_gb,
                        Some(c.disk_space.page_free_gb),
                        Severity::Notify,
                    ),
                ] {
                    let mut cfg = c.disk_space.base.clone();
                    cfg.severity = severity;
                    // Cap the floor relative to the filesystem, so a small
                    // partition is not judged against a threshold larger than
                    // the whole device.
                    let floor = c.disk_space.effective_floor(floor, size);
                    let ceiling = ceiling.map(|x| c.disk_space.effective_floor(x, size));
                    let below = avail < floor;
                    let above = ceiling.map(|x| avail >= x).unwrap_or(true);
                    out.push(single(
                        format!("disk_space_{suffix}:{where_}"),
                        format!("{where_} is low on space"),
                        cfg,
                        if below && above {
                            Verdict::unhealthy(format!(
                                "{where_} has {avail:.2} GB free of {:.1} GB ({:.1}% used), below the \
                                 {floor:.2} GB floor",
                                size,
                                fs.used_percent()
                            ))
                        } else {
                            Verdict::Healthy
                        },
                        owner.clone(),
                    ));
                }
            }

            if c.disk_fill.base.enabled {
                let f = &c.disk_fill;
                let key = disk_key(&snap.host, &fs.mountpoint);
                let projection = {
                    let entry = history.fs.entry(key.clone()).or_default();
                    entry.record(now_unix, fs.avail_bytes, f.sample_every, f.window);
                    entry.project_after_steps(f.min_history, f.min_samples, FILL_STEP_FLOOR)
                };
                history.projections.insert(key, projection.clone());

                let warming = matches!(projection, Projection::Insufficient { .. });
                for (suffix, within, floor, severity) in [
                    ("critical", f.page_within, None, f.base.severity),
                    (
                        "warn",
                        f.warn_within,
                        Some(f.page_within),
                        Severity::Notify,
                    ),
                ] {
                    let mut cfg = f.base.clone();
                    cfg.severity = severity;
                    let mut o = single(
                        format!("disk_fill_{suffix}:{where_}"),
                        format!("{where_} is filling up"),
                        cfg,
                        fill_verdict(&projection, &where_, within, floor, fs.avail_gb()),
                        owner.clone(),
                    );
                    // Still gathering history: bounded and self-resolving, so it
                    // must not be reported as a check that cannot be evaluated.
                    o.warming_up = warming;
                    out.push(o);
                }
            }

            if c.disk_inodes.base.enabled && fs.inodes_total > 0 {
                let used = fs.inodes_used_percent();
                for (suffix, floor, ceiling, severity) in [
                    (
                        "critical",
                        c.disk_inodes.page_percent,
                        None,
                        c.disk_inodes.base.severity,
                    ),
                    (
                        "warn",
                        c.disk_inodes.warn_percent,
                        Some(c.disk_inodes.page_percent),
                        Severity::Notify,
                    ),
                ] {
                    let mut cfg = c.disk_inodes.base.clone();
                    cfg.severity = severity;
                    let above = used >= floor;
                    let below = ceiling.map(|x| used < x).unwrap_or(true);
                    out.push(single(
                        format!("disk_inodes_{suffix}:{where_}"),
                        format!("{where_} is low on inodes"),
                        cfg,
                        if above && below {
                            Verdict::unhealthy(format!(
                                "{where_} has used {used:.1}% of its inodes; a filesystem can run out of these with space to spare"
                            ))
                        } else {
                            Verdict::Healthy
                        },
                        owner.clone(),
                    ));
                }
            }
        }
    }

    out
}

/// Peer liveness, fused with cluster-side evidence.
///
/// Peer silence is ambiguous -- dead machine, partitioned network, or a crashed
/// monitor -- so silence alone only ever notifies. It becomes a page only when a
/// second, independent source agrees: the cluster's own view saying that peer's
/// validator has stopped voting. Two unrelated observations pointing the same
/// way is what makes it worth waking someone.
///
/// The two checks are non-overlapping, so exactly one is ever active.
pub fn evaluate_peers(
    peers: &[PeerStatus],
    snapshots: &[Snapshot],
    config: &Config,
    stale_after: Duration,
    // `declared_maintenance`: the last deadline each peer declared while it was
    // still reachable. A box that reboots during planned work cannot tell anyone
    // it is in maintenance -- it is gone -- so the hub has to have remembered.
    declared_maintenance: &HashMap<String, u64>,
    now_unix: u64,
) -> Vec<CheckOutcome> {
    let mut out = Vec::new();
    let c = &config.checks;

    for p in peers {
        let health = p.health(stale_after);

        // Honour a maintenance window the peer declared before it went away.
        let in_maintenance = p
            .maintenance_until
            .or_else(|| declared_maintenance.get(&p.name).copied())
            .map(|until| now_unix < until)
            .unwrap_or(false);

        // What does the cluster independently say about that peer's validator?
        // `None` means we have no definite reading -- either the peer runs no
        // validator, or we could not see the cluster this cycle.
        let validator_voting: Option<bool> = p.validator.as_ref().and_then(|label| {
            let identity = config
                .validators
                .iter()
                .find(|v| v.display() == label)
                .map(|v| v.identity.clone())?;

            let mut saw_voting = false;
            let mut saw_stopped = false;
            for s in snapshots {
                match s.validators.get(&identity) {
                    Some(ValidatorObservation::Voting(_)) => saw_voting = true,
                    Some(ValidatorObservation::Delinquent(_))
                    | Some(ValidatorObservation::Absent) => saw_stopped = true,
                    _ => {}
                }
            }
            match (saw_voting, saw_stopped) {
                // Any endpoint seeing it vote means the validator is alive,
                // whatever its monitor is doing.
                (true, _) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            }
        });

        if c.machine_down.enabled {
            let fires =
                matches!(health, PeerHealth::Down(_)) && validator_voting == Some(false);
            out.push(CheckOutcome {
                id: format!("machine_down:{}", p.name),
                title: format!("{} appears to be hard down", p.name),
                // A declared window is deliberate and has a deadline: frozen,
                // never reported as a check that cannot be evaluated. The hub
                // reported every testnet box's peer checks as starved two
                // hours into the 2026-10-26 cluster restart.
                warming_up: in_maintenance,
                cfg: c.machine_down.clone(),
                verdict: if in_maintenance {
                    Verdict::unknown(format!(
                        "{} declared a maintenance window that has not expired",
                        p.name
                    ))
                } else if let PeerHealth::Unknown(why) = &health {
                    // Starting up, or not identifiable. Freeze rather than
                    // guess: this check can declare a machine dead, so it must
                    // never run on ambiguous evidence.
                    Verdict::unknown(why.clone())
                } else if fires {
                    Verdict::unhealthy(format!(
                        "{} is silent ({}) and the cluster reports {} has stopped voting; two independent sources agree the machine is gone",
                        p.name,
                        p.describe(stale_after),
                        p.validator.as_deref().unwrap_or("its validator")
                    ))
                } else {
                    Verdict::Healthy
                },
                tally: Tally::default(),
                // Lets a downed machine explain the delinquency it causes.
                owner: p.validator.clone(),
            });
        }

        if c.peer_down.enabled {
            // Only when `machine_down` is not already covering it.
            let fires = matches!(health, PeerHealth::Down(_))
                && validator_voting != Some(false);
            let detail = match &validator_voting {
                Some(true) => format!(
                    " -- but the cluster still sees {} voting, so this is lost visibility, not an outage",
                    p.validator.as_deref().unwrap_or("its validator")
                ),
                _ => String::new(),
            };
            out.push(CheckOutcome {
                id: format!("peer_down:{}", p.name),
                title: format!("Peer {} is not reporting", p.name),
                warming_up: in_maintenance,
                cfg: c.peer_down.clone(),
                verdict: if in_maintenance {
                    Verdict::unknown(format!(
                        "{} is in a declared maintenance window",
                        p.name
                    ))
                } else if let PeerHealth::Unknown(why) = &health {
                    Verdict::unknown(why.clone())
                } else if fires {
                    Verdict::unhealthy(format!(
                        "{} is not reporting: {}{detail}",
                        p.name,
                        p.describe(stale_after)
                    ))
                } else {
                    Verdict::Healthy
                },
                tally: Tally::default(),
                owner: None,
            });
        }
    }

    out
}

/// Nodes you operate, as opposed to third-party data sources.
///
/// A validator's own RPC answering but lagging is invisible to every other
/// check: `find_stale` quietly discards it, and on a non-voting spare there is
/// no vote account to go delinquent. Without this, a spare that crashed or fell
/// hours behind looks exactly like a healthy one.
/// Does each validator meet the delegation program's published floor?
///
/// Two non-overlapping bands: `critical` for the floor of the epoch already
/// running (stake at risk now, pages), `warn` for the floor that takes effect
/// next epoch (roughly an epoch left, Telegram).
///
/// The version is the one the validator announces in gossip, which is what
/// the foundation reads and what any endpoint can relay, so the check needs
/// nothing from the validator's own RPC port. A local endpoint is the
/// fallback, and it only speaks for the validator the local node identifies
/// as -- a hub listing five remote validators must not report its own build
/// as theirs. `reqs` of `None` yields Unknown: an unreachable foundation API
/// is not evidence about anyone.
pub fn evaluate_sfdp(
    snapshots: &[Snapshot],
    config: &Config,
    reqs: Option<&crate::sfdp::Requirements>,
    gossip: &HashMap<String, crate::sfdp::GossipNode>,
) -> Vec<CheckOutcome> {
    use crate::sfdp::{Client, Compliance, Floor};
    let sc = &config.checks.sfdp_version;
    if !sc.base.enabled || config.validators.is_empty() {
        return Vec::new();
    }
    let mc = config.quorum.min_confirmations;
    let stale = find_stale(snapshots, config.quorum.max_endpoint_lag_slots);
    let epoch = snapshots
        .iter()
        .filter_map(|s| s.epoch_info.as_ref().map(|e| e.epoch))
        .max();
    let local = snapshots.iter().find_map(|s| s.version.as_ref());
    let local_identity = snapshots.iter().find_map(|s| s.identity.as_deref());

    let mut out = Vec::new();
    for v in &config.validators {
        let announced = gossip.get(&v.identity);
        // Not in gossip, and the local node is some other validator: this box
        // has no way to know what that one runs.
        if announced.is_none() && local_identity.is_some_and(|id| id != v.identity) {
            continue;
        }
        let who = v.display().to_string();
        // (version, client id): gossip first, then the local node if it is
        // this validator.
        let running: Option<(&str, Option<&str>)> = match announced {
            Some(n) => Some((n.version.as_str(), n.client_id.as_deref())),
            None if local_identity == Some(v.identity.as_str()) => {
                local.map(|ver| (ver.solana_core.as_str(), None))
            }
            None => None,
        };
        let state = match (config.watchtower.sfdp_cluster(), reqs, running, epoch) {
            (None, _, _, _) => Err("cluster is not covered by the delegation program".to_string()),
            (_, None, _, _) => Err("SFDP required-version schedule not fetched yet".to_string()),
            (_, _, None, _) => Err(
                "the validator's version is not known: it is not in the gossip listing, and no \
                 local endpoint reports it"
                    .to_string(),
            ),
            (_, _, _, None) => Err("epoch not observed".to_string()),
            (Some(_), Some(r), Some((ver, client_id)), Some(epoch)) => {
                match semver::Version::parse(ver) {
                    Err(e) => Err(format!("validator version {ver:?} is not semver: {e}")),
                    Ok(parsed) => {
                        let client = Client::classify(client_id, &parsed);
                        match crate::sfdp::compliance(client, &parsed, epoch, r) {
                            None => Err(format!(
                                "the SFDP schedule publishes no requirement for {}",
                                client.name()
                            )),
                            Some(c) => Ok((c, format!("{} {ver}", client.name()))),
                        }
                    }
                }
            }
        };

        for (suffix, severity) in [
            ("critical", sc.base.severity),
            ("warn", Severity::Notify),
        ] {
            let mut cfg = sc.base.clone();
            cfg.severity = severity;
            let who2 = who.clone();
            let state2 = state.clone();
            let verdict = match &state2 {
                Err(why) => Verdict::unknown(why.clone()),
                Ok((c, ver)) => match (suffix, c) {
                    ("critical", Compliance::BelowCurrent { epoch, required: Floor::Min(required) }) => {
                        Verdict::unhealthy(format!(
                            "{who2} runs {ver} but the delegation program requires >= {required} \
                             as of epoch {epoch}, which has already started. Foundation stake is at \
                             risk until it is upgraded."
                        ))
                    }
                    ("critical", Compliance::BelowCurrent { epoch, required: Floor::NotAllowed }) => {
                        Verdict::unhealthy(format!(
                            "{who2} runs {ver}, a client the delegation program does not allow as \
                             of epoch {epoch}, which has already started. Foundation stake is at \
                             risk until it runs an allowed client."
                        ))
                    }
                    ("warn", Compliance::BelowNext { epoch, required: Floor::Min(required) }) => {
                        Verdict::unhealthy(format!(
                            "{who2} runs {ver}; the delegation program requires >= {required} \
                             from epoch {epoch}, the next one. Upgrade before it starts to keep \
                             foundation stake."
                        ))
                    }
                    ("warn", Compliance::BelowNext { epoch, required: Floor::NotAllowed }) => {
                        Verdict::unhealthy(format!(
                            "{who2} runs {ver}; the delegation program stops allowing that client \
                             from epoch {epoch}, the next one. Move to an allowed client before it \
                             starts to keep foundation stake."
                        ))
                    }
                    _ => Verdict::Healthy,
                },
            };
            // The version is one announced fact rather than something
            // endpoints corroborate, so every usable endpoint carries the same
            // verdict and quorum is met whenever the cluster is visible at all.
            out.push(outcome(
                format!("sfdp_version_{suffix}:{who}"),
                format!("{who} is below the delegation program's required version"),
                cfg,
                per_endpoint(snapshots, &stale, |_| verdict.clone()),
                mc,
            ));
        }
    }
    out
}

pub fn evaluate_nodes(snapshots: &[Snapshot], config: &Config) -> Vec<CheckOutcome> {
    let c = &config.checks.node_behind;
    if !c.base.enabled {
        return Vec::new();
    }

    let best = snapshots
        .iter()
        .filter_map(|s| s.epoch_info.as_ref().map(|e| e.absolute_slot))
        .max();

    let mut out = Vec::new();
    for ep in config.endpoints.iter().filter(|e| e.monitor) {
        let snap = snapshots.iter().find(|s| s.endpoint == ep.name);
        let verdict = match (snap, best) {
            // Nothing answered anywhere. Our node may be fine and our view
            // broken; blaming it would page for our own network being down.
            (_, None) => Verdict::unknown("no endpoint reported a slot this cycle"),
            // Our node is silent while others answered -- now the silence means
            // something.
            (Some(s), Some(_)) if !s.is_usable() => {
                let why = s
                    .config_errors
                    .first()
                    .or_else(|| s.transient_errors.first())
                    .cloned()
                    .unwrap_or_else(|| "no answer".into());
                Verdict::unhealthy(format!("{} is not responding: {why}", ep.name))
            }
            (Some(s), Some(best)) => {
                let slot = s.epoch_info.as_ref().map(|e| e.absolute_slot).unwrap_or(0);
                let lag = best.saturating_sub(slot);
                if lag > c.max_slots {
                    Verdict::unhealthy(format!(
                        "{} is {lag} slots behind the cluster (limit {}); a node this far back is not ready to serve or take over",
                        ep.name, c.max_slots
                    ))
                } else {
                    Verdict::Healthy
                }
            }
            _ => Verdict::unknown("endpoint not probed this cycle"),
        };

        out.push(single(
            format!("node_behind:{}", ep.name),
            format!("{} is behind or unreachable", ep.name),
            c.base.clone(),
            verdict,
            node_owner(ep, snap, config),
        ));
    }
    out
}

/// The validator a monitored endpoint is the RPC of, when that can be told.
///
/// The node's own identity is the authority, but an unreachable node reports
/// none, and that is exactly when it matters: chimpions-mainnet's local RPC was
/// down for its whole restart on 2026-10-23 and paged alongside the
/// delinquency it was part of. So a loopback endpoint also belongs to the
/// validator its loopback host declares, or to the only validator configured.
fn node_owner(
    ep: &crate::config::EndpointConfig,
    snap: Option<&Snapshot>,
    config: &Config,
) -> Option<String> {
    let label_of = |identity: &str| {
        config
            .validators
            .iter()
            .find(|v| v.identity == identity)
            .map(|v| v.display().to_string())
    };
    if let Some(identity) = snap.and_then(|s| s.identity.as_deref()) {
        // A node that answers as some other identity (a spare, a failover box
        // holding its own key) is not any configured validator's RPC.
        return label_of(identity);
    }
    if !crate::selfcheck::is_loopback(&ep.url) {
        return None;
    }
    let mut declared: Vec<&str> = config
        .hosts
        .iter()
        .filter(|h| crate::selfcheck::is_loopback(&h.url))
        .filter_map(|h| h.validator.as_deref())
        .collect();
    declared.sort_unstable();
    declared.dedup();
    match (declared.as_slice(), config.validators.as_slice()) {
        ([one], _) => Some(one.to_string()),
        ([], [only]) => Some(only.display().to_string()),
        _ => None,
    }
}

/// The configured `[[advisories]]` against every host: three checks per pair,
/// or one for an advisory with no mitigation. Always emitted, so a host whose
/// exporter stops answering reads Unknown rather than dropping off the list.
pub fn evaluate_advisories(
    snapshots: &[HostSnapshot],
    config: &Config,
    tracked: &crate::advisory::Tracked,
) -> Vec<CheckOutcome> {
    let base = &config.checks.host_advisory.base;
    if !base.enabled {
        return Vec::new();
    }
    let follow_up = CheckConfig {
        severity: Severity::Notify,
        ..base.clone()
    };

    let mut out = Vec::new();
    for snap in snapshots {
        let mitigated = config
            .hosts
            .iter()
            .find(|h| h.name == snap.host)
            .map(|h| h.mitigated.as_slice())
            .unwrap_or(&[]);
        for adv in &config.advisories {
            let label = adv.label();
            let subject = format!("{} {}", snap.host, adv.id);
            let a = match &snap.error {
                // A dead exporter only matters if it was the source of the
                // kernel: for the machine perch is on, that is read directly.
                // "No mountpoint matched" is a filesystem complaint and says
                // nothing about the kernel facts.
                Some(err)
                    if err != crate::node_exporter::NOTHING_MATCHED && snap.facts.kernel_release.is_none() =>
                {
                    crate::advisory::Assessment {
                        exposed: Verdict::unknown(format!("node_exporter unreachable: {err}")),
                        upgrade: None,
                        restore: None,
                    }
                }
                _ => crate::advisory::assess(&snap.host, adv, &snap.facts, tracked, mitigated.contains(&adv.id)),
            };
            out.push(single(
                format!("advisory_exposed:{subject}"),
                format!("{} is exposed to {label}", snap.host),
                base.clone(),
                a.exposed,
                None,
            ));
            if let Some(v) = a.upgrade {
                out.push(single(
                    format!("advisory_upgrade:{subject}"),
                    format!("{} can boot a kernel patched for {label}", snap.host),
                    follow_up.clone(),
                    v,
                    None,
                ));
            }
            if let Some(v) = a.restore {
                out.push(single(
                    format!("advisory_restore:{subject}"),
                    format!("{} is still marked mitigated for {label}", snap.host),
                    follow_up.clone(),
                    v,
                    None,
                ));
            }
        }
    }
    out
}

/// What each Firedancer says about itself, for hosts that set `firedancer_url`.
///
/// One source per host, so nothing is corroborated, and the tri-state rule
/// carries the weight instead. A metric this build does not export produces
/// no check at all. A page that could not be fetched produces only
/// `firedancer_down`, which is Unhealthy when something else shows the machine
/// is up and Unknown when nothing does -- so a watchtower that merely cannot
/// reach the box never pages for it, and an outage is one alert, not six.
pub fn evaluate_firedancer(
    snapshots: &[crate::firedancer::Snapshot],
    hosts: &[HostSnapshot],
    config: &Config,
    now_unix: u64,
) -> Vec<CheckOutcome> {
    use crate::firedancer::{replay, turbine, vote, Scrape};

    let c = &config.checks;
    let mut out = Vec::new();

    for snap in snapshots {
        let host = &snap.host;
        let host_cfg = config.hosts.iter().find(|h| &h.name == host);
        let owner = host_cfg.and_then(|h| h.validator.clone());

        // The machine is known to be up when perch is on it, or when its
        // node_exporter answered in this same cycle. Only then does a silent
        // metrics port say anything about Firedancer.
        let machine_up = host_cfg.is_some_and(|h| h.is_local())
            || hosts.iter().any(|h| {
                &h.host == host
                    && h.error.as_deref().is_none_or(|e| e == crate::node_exporter::NOTHING_MATCHED)
            });

        if c.firedancer_down.enabled {
            let verdict = match &snap.scrape {
                Scrape::Ok(_) => Verdict::Healthy,
                Scrape::Unreachable(err) if machine_up => Verdict::unhealthy(format!(
                    "Firedancer on {host} is not answering on its metrics port while the machine is up: \
                     {err}. The validator process has exited or is hung"
                )),
                Scrape::Unreachable(err) => Verdict::unknown(format!("firedancer metrics unreachable: {err}")),
                Scrape::Unrecognised => Verdict::unknown(
                    "the firedancer_url answered with no Firedancer metrics; check that it points at \
                     the [tiles.metric] port",
                ),
            };
            out.push(single(
                format!("firedancer_down:{host}"),
                format!("Firedancer on {host} is not answering"),
                c.firedancer_down.clone(),
                verdict,
                owner.clone(),
            ));
        }

        let Scrape::Ok(m) = &snap.scrape else { continue };

        if c.firedancer_state.enabled {
            // Until replay first reaches the tip, "behind" and "not voting"
            // describe a start-up, which ends on its own.
            let catching_up = (m.caught_up == Some(false)).then(|| {
                match m.boot_time_unix.filter(|b| *b <= now_unix) {
                    Some(boot) => format!(
                        "still catching up, {} after it started",
                        humantime::format_duration(Duration::from_secs((now_unix - boot) / 60 * 60))
                    ),
                    None => "still catching up after a start".to_string(),
                }
            });
            let not_started = || (Verdict::unknown("not started yet"), true);
            let unrecognised = |name: &str, v: u64| {
                (Verdict::unknown(format!("{name} is {v}, a state this version of perch does not know")), false)
            };

            // `None` for a subsystem this node does not run: nothing to judge.
            let vote_verdict = m.vote_state.and_then(|v| match v {
                vote::DISABLED => None,
                vote::VOTING => Some((Verdict::Healthy, false)),
                vote::NOT_STARTED => Some(not_started()),
                vote::DELINQUENT => Some((
                    Verdict::unhealthy(format!(
                        "Firedancer on {host} reports its own voting as delinquent: its votes trail the \
                         cluster by more than its threshold, or have stopped"
                    )),
                    false,
                )),
                vote::INADMISSIBLE => Some((
                    Verdict::unhealthy(format!(
                        "Firedancer on {host} is voting, but reports that its vote account fails the \
                         validator admission filter, so the votes do not count"
                    )),
                    false,
                )),
                other => Some(unrecognised("diag_vote_state", other)),
            });
            let replay_verdict = m.replay_state.and_then(|v| match v {
                replay::DISABLED => None,
                replay::RUNNING => Some((Verdict::Healthy, false)),
                replay::NOT_STARTED => Some(not_started()),
                replay::BEHIND => Some((
                    Verdict::unhealthy(format!(
                        "Firedancer on {host} reports replay as behind: it is lagging the blocks it \
                         receives, or has stopped advancing"
                    )),
                    false,
                )),
                other => Some(unrecognised("diag_replay_state", other)),
            });
            let turbine_verdict = m.turbine_state.and_then(|v| match v {
                turbine::DISABLED => None,
                // Repair carrying more than turbine is slow, not stopped, and
                // is how every catch-up looks.
                turbine::RUNNING | turbine::REPAIR_OUTPACING => Some((Verdict::Healthy, false)),
                turbine::NOT_STARTED => Some(not_started()),
                turbine::STALLED => Some((
                    Verdict::unhealthy(format!(
                        "Firedancer on {host} reports turbine as stalled: no new slots are arriving \
                         from the cluster"
                    )),
                    false,
                )),
                other => Some(unrecognised("diag_turbine_state", other)),
            });

            for (kind, title, verdict) in [
                ("firedancer_vote", "is not voting normally", vote_verdict),
                ("firedancer_replay", "has fallen behind", replay_verdict),
                ("firedancer_turbine", "is receiving no blocks", turbine_verdict),
            ] {
                let Some((verdict, warming)) = verdict else { continue };
                let (verdict, warming) = match (&catching_up, &verdict) {
                    (Some(why), Verdict::Unhealthy(_) | Verdict::Unknown(_)) => (Verdict::unknown(why.clone()), true),
                    _ => (verdict, warming),
                };
                let mut o = single(
                    format!("{kind}:{host}"),
                    format!("Firedancer on {host} {title}"),
                    c.firedancer_state.clone(),
                    verdict,
                    owner.clone(),
                );
                o.warming_up = warming;
                out.push(o);
            }
        }

        if c.firedancer_tile.base.enabled && m.has_heartbeats() {
            let stalled = m.stalled_tiles(c.firedancer_tile.stale_after);
            let verdict = if stalled.is_empty() {
                Verdict::Healthy
            } else {
                let shown: Vec<String> = stalled
                    .iter()
                    .take(5)
                    .map(|(name, behind)| {
                        format!("{name} ({})", humantime::format_duration(Duration::from_secs(behind.as_secs())))
                    })
                    .collect();
                let more = match stalled.len() - shown.len() {
                    0 => String::new(),
                    n => format!(" and {n} more"),
                };
                Verdict::unhealthy(format!(
                    "{} tile(s) of Firedancer on {host} are marked running but have stopped \
                     heartbeating: {}{more}",
                    stalled.len(),
                    shown.join(", ")
                ))
            };
            out.push(single(
                format!("firedancer_tile:{host}"),
                format!("Firedancer on {host} has a stalled tile"),
                c.firedancer_tile.base.clone(),
                verdict,
                owner.clone(),
            ));
        }

        if let (true, Some(used)) = (c.firedancer_accounts.base.enabled, m.accounts_used_percent()) {
            let a = &c.firedancer_accounts;
            for (suffix, floor, ceiling, severity) in [
                ("critical", a.page_percent, None, a.base.severity),
                ("warn", a.warn_percent, Some(a.page_percent), Severity::Notify),
            ] {
                let mut cfg = a.base.clone();
                cfg.severity = severity;
                let inside = used >= floor && ceiling.is_none_or(|x| used < x);
                out.push(single(
                    format!("firedancer_accounts_{suffix}:{host}"),
                    format!("Firedancer on {host} is running out of accounts index"),
                    cfg,
                    if inside {
                        Verdict::unhealthy(format!(
                            "Firedancer on {host} has used {used:.1}% of its accounts index ({} of {} \
                             entries, limit {floor:.0}%); the capacity is fixed when it starts, so \
                             raising it means a config change and a restart",
                            m.accounts_used.unwrap_or(0),
                            m.accounts_capacity.unwrap_or(0)
                        ))
                    } else {
                        Verdict::Healthy
                    },
                    owner.clone(),
                ));
            }
        }
    }
    out
}

fn disk_check_kinds(c: &crate::config::Checks) -> Vec<(&'static str, CheckConfig)> {
    let mut v = Vec::new();
    if c.disk_readonly.enabled {
        v.push(("disk_readonly", c.disk_readonly.clone()));
    }
    if c.disk_space.base.enabled {
        v.push(("disk_space_critical", c.disk_space.base.clone()));
    }
    if c.disk_fill.base.enabled {
        v.push(("disk_fill_critical", c.disk_fill.base.clone()));
    }
    v
}

/// Bands are non-overlapping, so exactly one of warn/critical is ever active.
fn fill_verdict(
    projection: &Projection,
    where_: &str,
    within: Duration,
    floor: Option<Duration>,
    avail_gb: f64,
) -> Verdict {
    match projection {
        Projection::Insufficient { have, need } => Verdict::unknown(format!(
            "only {} of history, need {}",
            humantime::format_duration(Duration::from_secs(have.as_secs())),
            humantime::format_duration(Duration::from_secs(need.as_secs()))
        )),
        Projection::NotFilling => Verdict::Healthy,
        Projection::Filling {
            time_to_full,
            bytes_per_sec,
        } => {
            let inside = *time_to_full <= within;
            let outside_floor = floor.map(|f| *time_to_full > f).unwrap_or(true);
            if inside && outside_floor {
                Verdict::unhealthy(format!(
                    "{where_} has {avail_gb:.1} GB free and is filling at {}; projected full in {}",
                    rate_per_hour(*bytes_per_sec),
                    humantime::format_duration(Duration::from_secs(time_to_full.as_secs()))
                ))
            } else {
                Verdict::Healthy
            }
        }
    }
}

fn lag_verdict<F>(
    s: &Snapshot,
    identity: &str,
    who: &str,
    max_slots: u64,
    what: &str,
    extract: F,
) -> Verdict
where
    F: Fn(&crate::snapshot::VoteAccountInfo) -> u64,
{
    let Some(epoch) = s.epoch_info.as_ref() else {
        return Verdict::unknown("no cluster slot from this endpoint");
    };
    let Some(info) = s.validators.get(identity).and_then(|o| o.info()) else {
        return Verdict::unknown(format!("{what} not observed"));
    };
    let value = extract(info);
    if value == 0 {
        return Verdict::unknown(format!("{what} not reported"));
    }
    // An endpoint whose own slot is behind the validator's vote is stale, not
    // evidence of anything. Saturating here would read as a lag of 0, i.e. a
    // false Healthy, so say so explicitly instead.
    if value > epoch.absolute_slot {
        return Verdict::unknown(format!(
            "endpoint slot {} is behind the reported {what} {value}",
            epoch.absolute_slot
        ));
    }
    let lag = epoch.absolute_slot - value;
    if lag > max_slots {
        Verdict::unhealthy(format!(
            "{who} {what} is {lag} slots behind the cluster (limit {max_slots})"
        ))
    } else {
        Verdict::Healthy
    }
}

/// Whether a saved check state could still be produced by this binary with
/// this config.
///
/// A state nothing produces any more can never resolve: it stays "firing"
/// forever, and a PagerDuty incident it opened stays open. That happened when
/// `vote_balance_critical` was removed -- refi-main's incident sat open for two
/// weeks. Removed check kinds, disabled checks, and validators, peers, hosts or
/// endpoints taken out of the config all produce such states.
///
/// Deliberately not "absent from this cycle": a filesystem missing from one
/// scrape, or a spoke skipping cluster checks while it is not the owner, is
/// still configured and must keep its state.
pub fn still_configured(id: &str, config: &Config) -> bool {
    let c = &config.checks;
    let (kind, subject) = match id.split_once(':') {
        Some((k, s)) => (k, Some(s)),
        None => (id, None),
    };
    let validator = |s: Option<&str>| s.is_some_and(|s| config.validators.iter().any(|v| v.display() == s));
    let peer = |s: Option<&str>| s.is_some_and(|s| config.peers.iter().any(|p| p.name == s));
    // Disk subjects are "<host> <mountpoint>".
    let host = |s: Option<&str>| {
        s.and_then(|s| s.split_once(' ')).is_some_and(|(h, _)| config.hosts.iter().any(|x| x.name == h))
    };
    let firedancer = |s: Option<&str>| {
        s.is_some_and(|s| config.hosts.iter().any(|x| x.name == s && x.firedancer_url.is_some()))
    };
    match kind {
        "vote_delinquent" => c.vote_delinquent.enabled && validator(subject),
        "vote_account_missing" => c.vote_account_missing.enabled && validator(subject),
        "vote_lag" => c.vote_lag.base.enabled && validator(subject),
        "vote_stalled" => c.vote_stalled.enabled && validator(subject),
        // Only produced for validators with an expected commission set.
        "commission_changed" => {
            c.commission_changed.enabled
                && subject.is_some_and(|s| {
                    config.validators.iter().any(|v| {
                        v.display() == s
                            && (v.expected_commission_bps().is_some()
                                || v.expected_block_revenue_commission_bps.is_some())
                    })
                })
        }
        "vote_credit_rate_critical" | "vote_credit_rate_warn" => {
            c.vote_credit_rate.base.enabled && validator(subject)
        }
        "skip_rate_critical" | "skip_rate_warn" => c.skip_rate.base.enabled && validator(subject),
        "sfdp_version_critical" | "sfdp_version_warn" => c.sfdp_version.base.enabled && validator(subject),
        "vault_invoices_critical" | "vault_invoices_warn" => {
            c.vault_invoices.base.enabled && config.pool_endpoints() > 0 && validator(subject)
        }
        "jpool_bond_critical" | "jpool_bond_warn" => {
            c.jpool_bond.base.enabled && config.pool_endpoints() > 0 && validator(subject)
        }
        "vote_admission_critical" | "vote_admission_warn" => {
            c.vote_admission.base.enabled && validator(subject)
        }
        "cluster_stake" => c.cluster_stake.base.enabled,
        "cluster_stalled" => c.cluster_stalled.enabled,
        "disk_space_critical" | "disk_space_warn" => c.disk_space.base.enabled && host(subject),
        "disk_fill_critical" | "disk_fill_warn" => c.disk_fill.base.enabled && host(subject),
        "disk_inodes_critical" | "disk_inodes_warn" => c.disk_inodes.base.enabled && host(subject),
        "disk_readonly" => c.disk_readonly.enabled && host(subject),
        // Only produced for a configured mountpoint.
        "disk_missing" => {
            c.disk_missing.enabled
                && subject.and_then(|s| s.split_once(' ')).is_some_and(|(h, m)| {
                    config.hosts.iter().any(|x| x.name == h && x.mountpoints.iter().any(|p| p == m))
                })
        }
        // Subjects are "<host> <advisory id>".
        "advisory_exposed" | "advisory_upgrade" | "advisory_restore" => {
            c.host_advisory.base.enabled
                && subject.and_then(|s| s.split_once(' ')).is_some_and(|(h, id)| {
                    config.hosts.iter().any(|x| x.name == h) && config.advisories.iter().any(|a| a.id == id)
                })
        }
        "node_behind" => {
            c.node_behind.base.enabled
                && subject.is_some_and(|s| config.endpoints.iter().any(|e| e.name == s && e.monitor))
        }
        // Subjects are the host name alone.
        "firedancer_down" => c.firedancer_down.enabled && firedancer(subject),
        "firedancer_vote" | "firedancer_replay" | "firedancer_turbine" => {
            c.firedancer_state.enabled && firedancer(subject)
        }
        "firedancer_tile" => c.firedancer_tile.base.enabled && firedancer(subject),
        "firedancer_accounts_critical" | "firedancer_accounts_warn" => {
            c.firedancer_accounts.base.enabled && firedancer(subject)
        }
        "peer_down" => c.peer_down.enabled && peer(subject),
        "machine_down" => c.machine_down.enabled && peer(subject),
        // A kind this version does not have at all.
        _ => false,
    }
}

/// Saved states that nothing produced this cycle and nothing ever will again.
pub fn orphaned<'a>(
    state_ids: impl Iterator<Item = &'a String>,
    outcomes: &[CheckOutcome],
    config: &Config,
) -> Vec<String> {
    let produced: std::collections::HashSet<&str> = outcomes.iter().map(|o| o.id.as_str()).collect();
    let mut out: Vec<String> = state_ids
        .filter(|id| !produced.contains(id.as_str()) && !still_configured(id, config))
        .cloned()
        .collect();
    out.sort();
    out
}

/// The cluster lists no vote account for this identity: a spare, a failover
/// node, or anything else that is not voting. Admission does not apply, so
/// neither band should warn. A vote account that goes
/// missing from a voting validator is `vote_account_missing`'s page, not these.
fn not_voting(s: &Snapshot, identity: &str) -> bool {
    matches!(s.validators.get(identity), Some(ValidatorObservation::Absent))
}

pub(crate) fn position(s: &Snapshot) -> Option<crate::alpenglow::EpochPosition> {
    s.epoch_info.as_ref().map(|e| crate::alpenglow::EpochPosition {
        epoch: e.epoch,
        absolute_slot: e.absolute_slot,
        slot_index: e.slot_index,
        slots_in_epoch: e.slots_in_epoch,
    })
}

/// Commission the vote account earned last epoch, from whichever endpoint
/// keeps that history. Shared across endpoints rather than corroborated: it is
/// a past fact used as an input, and most public endpoints have pruned it, so
/// letting each endpoint use only its own answer would have the ones without
/// it outvote the one that knows.
pub(crate) fn income_for(snapshots: &[Snapshot], identity: &str) -> Option<u64> {
    snapshots.iter().find_map(|s| s.vote_income.get(identity).copied())
}

fn admission_verdict(
    s: &Snapshot,
    identity: &str,
    who: &str,
    critical: bool,
    warn_epochs: u64,
    income: Option<u64>,
) -> Verdict {
    let Some(vote) = s.vote_states.get(identity) else {
        if not_voting(s, identity) {
            return Verdict::Healthy;
        }
        return Verdict::unknown("vote account not observed");
    };
    let (Some(rent), Some(pos)) = (s.vote_rent_lamports, position(s)) else {
        return Verdict::unknown("rent minimum or epoch not observed");
    };
    if pos.slots_in_epoch == 0 {
        return Verdict::unknown("epoch length not reported");
    }
    let req = crate::alpenglow::requirement(rent, &pos);
    if critical {
        crate::alpenglow::critical(who, vote, &req)
    } else {
        crate::alpenglow::warn(who, vote, &req, income, warn_epochs)
    }
}

fn commission_verdict(
    who: &str,
    s: &Snapshot,
    identity: &str,
    expected_bps: Option<u16>,
    expected_block_bps: Option<u16>,
) -> Verdict {
    let pct = |bps: u16| format!("{}%", bps as f64 / 100.0);
    let mut wrong = Vec::new();
    let vote = s.vote_states.get(identity);
    if let Some(expected) = expected_bps {
        // Basis points from the vote account when it reports them; otherwise
        // the whole-percent field, which is exact only for whole percents.
        match (vote.and_then(|v| v.inflation_commission_bps), s.validators.get(identity).and_then(|o| o.info())) {
            (Some(bps), _) if bps != expected => {
                wrong.push(format!("inflation commission is {}, expected {}", pct(bps), pct(expected)))
            }
            (Some(_), _) => {}
            (None, Some(i)) if expected % 100 == 0 => {
                if i.commission as u16 * 100 != expected {
                    wrong.push(format!("commission is {}%, expected {}", i.commission, pct(expected)));
                }
            }
            (None, Some(_)) => return Verdict::unknown("endpoint reports whole-percent commission only"),
            (None, None) => return Verdict::unknown("commission not observed"),
        }
    }
    if let Some(expected) = expected_block_bps {
        match vote.and_then(|v| v.block_revenue_commission_bps) {
            Some(bps) if bps != expected => wrong.push(format!(
                "block-revenue commission is {}, expected {}",
                pct(bps),
                pct(expected)
            )),
            Some(_) => {}
            None => return Verdict::unknown("block-revenue commission not reported"),
        }
    }
    if wrong.is_empty() {
        Verdict::Healthy
    } else {
        Verdict::unhealthy(format!("{who} {}", wrong.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{EpochInfo, VoteAccountInfo};

    fn vai(node: &str, last_vote: u64, credits: u64, commission: u8) -> VoteAccountInfo {
        VoteAccountInfo {
            vote_pubkey: format!("vote-{node}"),
            node_pubkey: node.into(),
            activated_stake: 1,
            commission,
            last_vote,
            epoch_credits: vec![(10, credits, 0)],
        }
    }

    fn snap(name: &str, slot: u64, obs: ValidatorObservation) -> Snapshot {
        let mut s = Snapshot {
            endpoint: name.into(),
            version: None,
            identity: None,
            epoch_info: Some(EpochInfo {
                absolute_slot: slot,
                epoch: 10,
                slot_index: 100,
                slots_in_epoch: 432_000,
            }),
            validators: HashMap::new(),
            vote_rent_lamports: None,
            vote_states: HashMap::new(),
            vote_income: HashMap::new(),
            vault_invoices: HashMap::new(),
            jpool: HashMap::new(),
            pools_refused: false,
            block_production: HashMap::new(),
            cluster_stake: None,
            transient_errors: vec![],
            config_errors: vec![],
        };
        s.validators.insert("val".into(), obs);
        s
    }

    fn snap_at(name: &str, slot: u64) -> Snapshot {
        snap(
            name,
            slot,
            ValidatorObservation::Voting(vai("val", slot - 10, 5, 8)),
        )
    }

    fn cfg_with_monitored_endpoint(max_slots: u64) -> Config {
        Config::parse(&format!(
            "[[endpoints]]\nname = \"localhost\"\nurl = \"http://127.0.0.1:8899\"\n\
             monitor = true\n\
             [[endpoints]]\nname = \"remote\"\nurl = \"https://r.example/rpc\"\n\
             [[validators]]\nidentity = \"GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv\"\n\
             [checks.node_behind]\npending_for = \"10m\"\nseverity = \"page\"\n\
             max_slots = {max_slots}\n"
        ))
        .unwrap()
    }

    fn bare_snapshot(name: &str, slot: Option<u64>) -> Snapshot {
        Snapshot {
            endpoint: name.into(),
            version: None,
            identity: None,
            epoch_info: slot.map(|s| EpochInfo {
                absolute_slot: s,
                epoch: 10,
                slot_index: 1,
                slots_in_epoch: 432_000,
            }),
            validators: HashMap::new(),
            vote_rent_lamports: None,
            vote_states: HashMap::new(),
            vote_income: HashMap::new(),
            vault_invoices: HashMap::new(),
            jpool: HashMap::new(),
            pools_refused: false,
            block_production: HashMap::new(),
            cluster_stake: None,
            transient_errors: vec![],
            config_errors: vec![],
        }
    }

    fn peer_status(name: &str, reachable: bool, maint: Option<u64>) -> PeerStatus {
        PeerStatus {
            name: name.into(),
            priority: 2,
            validator: Some("v1".into()),
            reachable,
            last_cycle_age: reachable.then(|| Duration::from_secs(10)),
            visible: Some(true),
            version: Some("0.1.0".into()),
            uptime: Some(Duration::from_secs(3600)),
            maintenance_until: maint,
            cluster: None,
            error: (!reachable).then(|| "unreachable".to_string()),
        }
    }

    fn peer_cfg() -> Config {
        Config::parse(
            "[[endpoints]]\nname=\"a\"\nurl=\"https://a.example/rpc\"\n\
             [[endpoints]]\nname=\"b\"\nurl=\"https://b.example/rpc\"\n\
             [[validators]]\nidentity=\"GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv\"\n\
             label=\"v1\"\n\
             [checks.machine_down]\nenabled=true\npending_for=\"0s\"\nseverity=\"page\"\n\
             [checks.peer_down]\nenabled=true\npending_for=\"0s\"\nseverity=\"notify\"\n",
        )
        .unwrap()
    }

    #[test]
    fn a_rebooting_peer_in_declared_maintenance_is_not_reported_dead() {
        // The case this exists for: the box reboots during planned work, so it
        // cannot tell anyone it is in maintenance -- it is gone. The hub has to
        // honour what it remembered from before.
        let c = peer_cfg();
        let gone = vec![peer_status("chimpions-mainnet", false, None)];
        let remembered: HashMap<String, u64> =
            [("chimpions-mainnet".to_string(), 9_999_999_999u64)]
                .into_iter()
                .collect();
        let out = evaluate_peers(&gone, &[], &c, Duration::from_secs(180), &remembered, 1_000);
        for o in &out {
            assert!(
                matches!(o.verdict, Verdict::Unknown(_)),
                "{} should be frozen during maintenance, got {:?}",
                o.id,
                o.verdict
            );
        }
    }

    /// The hub reported every testnet box's peer checks as "cannot be
    /// evaluated" two hours into the 2026-10-26 cluster restart. A declared
    /// window is deliberate and has a deadline: waiting, not blindness.
    #[test]
    fn a_declared_maintenance_window_is_waiting_not_starved() {
        let c = peer_cfg();
        let now = 1_700_000_000;
        let out = evaluate_peers(&[peer_status("hub", false, Some(now + 3600))], &[], &c, Duration::from_secs(300), &HashMap::new(), now);
        for id in ["machine_down:hub", "peer_down:hub"] {
            let o = out.iter().find(|o| o.id == id).unwrap();
            assert!(matches!(o.verdict, Verdict::Unknown(_)), "{id} is frozen");
            assert!(o.warming_up, "{id} must not count toward starvation");
        }
        // Without a window, an unknown peer is still one that cannot be judged.
        let out = evaluate_peers(&[peer_status("hub", true, None)], &[], &c, Duration::from_secs(300), &HashMap::new(), now);
        assert!(out.iter().all(|o| !o.warming_up));
    }

    #[test]
    fn a_peer_that_vanishes_without_declaring_maintenance_is_still_reported() {
        let c = peer_cfg();
        let gone = vec![peer_status("chimpions-mainnet", false, None)];
        let out = evaluate_peers(
            &gone,
            &[],
            &c,
            Duration::from_secs(180),
            &HashMap::new(),
            1_000,
        );
        assert!(
            out.iter().any(|o| matches!(o.verdict, Verdict::Unhealthy(_))),
            "an undeclared disappearance must still be reported"
        );
    }

    #[test]
    fn an_expired_maintenance_window_stops_suppressing() {
        // A restart that never finishes is an outage, not maintenance.
        let c = peer_cfg();
        let gone = vec![peer_status("chimpions-mainnet", false, None)];
        let expired: HashMap<String, u64> =
            [("chimpions-mainnet".to_string(), 500u64)].into_iter().collect();
        let out = evaluate_peers(&gone, &[], &c, Duration::from_secs(180), &expired, 1_000);
        assert!(
            out.iter().any(|o| matches!(o.verdict, Verdict::Unhealthy(_))),
            "an expired window must not keep suppressing"
        );
    }

    #[test]
    fn a_monitored_node_keeping_up_is_healthy() {
        let c = cfg_with_monitored_endpoint(300);
        let snaps = vec![
            bare_snapshot("localhost", Some(447_000_000)),
            bare_snapshot("remote", Some(447_000_050)),
        ];
        let out = evaluate_nodes(&snaps, &c);
        assert_eq!(out.len(), 1, "only the monitored endpoint is checked");
        assert_eq!(out[0].id, "node_behind:localhost");
        assert_eq!(out[0].verdict, Verdict::Healthy);
    }

    #[test]
    fn a_monitored_node_falling_behind_is_unhealthy() {
        // The failover spare drifting back. No vote account is involved, so no
        // other check can see this.
        let c = cfg_with_monitored_endpoint(300);
        let snaps = vec![
            bare_snapshot("localhost", Some(446_990_000)),
            bare_snapshot("remote", Some(447_000_000)),
        ];
        let out = evaluate_nodes(&snaps, &c);
        assert!(matches!(out[0].verdict, Verdict::Unhealthy(_)), "{:?}", out[0].verdict);
        assert!(out[0].verdict.detail().unwrap().contains("10000 slots behind"));
    }

    #[test]
    fn a_monitored_node_that_stops_answering_is_unhealthy() {
        let c = cfg_with_monitored_endpoint(300);
        let snaps = vec![
            bare_snapshot("localhost", None),
            bare_snapshot("remote", Some(447_000_000)),
        ];
        let out = evaluate_nodes(&snaps, &c);
        assert!(matches!(out[0].verdict, Verdict::Unhealthy(_)));
        assert!(out[0].verdict.detail().unwrap().contains("not responding"));
    }

    #[test]
    fn a_blind_cycle_leaves_the_node_check_unknown() {
        // Nothing answered anywhere: we cannot tell whether our node is behind
        // or the whole view is broken, and guessing would page for our own
        // network being down.
        let c = cfg_with_monitored_endpoint(300);
        let snaps = vec![bare_snapshot("localhost", None), bare_snapshot("remote", None)];
        let out = evaluate_nodes(&snaps, &c);
        assert!(matches!(out[0].verdict, Verdict::Unknown(_)), "{:?}", out[0].verdict);
    }

    #[test]
    fn unmonitored_endpoints_are_never_checked() {
        // A third-party provider going down is not your problem and must not page.
        let c = cfg_with_monitored_endpoint(300);
        let snaps = vec![
            bare_snapshot("localhost", Some(447_000_000)),
            bare_snapshot("remote", None),
        ];
        let out = evaluate_nodes(&snaps, &c);
        assert!(out.iter().all(|o| o.id != "node_behind:remote"));
    }

    #[test]
    fn an_endpoint_far_behind_the_others_is_marked_stale() {
        let snaps = vec![
            snap_at("fresh_a", 312_874_910),
            snap_at("fresh_b", 312_874_908),
            snap_at("laggard", 312_864_910),
        ];
        let stale = find_stale(&snaps, 300);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale.get("laggard"), Some(&10_000));
    }

    #[test]
    fn normal_jitter_between_endpoints_is_not_stale() {
        // Endpoints are always a few slots apart; that must not disqualify them.
        let snaps = vec![
            snap_at("a", 312_874_910),
            snap_at("b", 312_874_880),
            snap_at("c", 312_874_850),
        ];
        assert!(find_stale(&snaps, 300).is_empty());
    }

    #[test]
    fn a_stale_endpoint_votes_unknown_rather_than_healthy() {
        // The failure this prevents: a frozen node reports an old lastVote
        // against its own old slot, computes a small lag, and returns Healthy --
        // voting down a real problem that the live endpoints can see.
        let snaps = vec![
            snap_at("fresh_a", 312_874_910),
            snap_at("fresh_b", 312_874_908),
            snap_at("frozen", 312_774_910),
        ];
        let stale = find_stale(&snaps, 300);
        let verdicts = per_endpoint(&snaps, &stale, |_| Verdict::Healthy);

        let frozen = verdicts.iter().find(|(n, _)| n == "frozen").unwrap();
        assert!(
            matches!(frozen.1, Verdict::Unknown(_)),
            "a frozen endpoint must not vote Healthy, got {}",
            frozen.1
        );
        assert_eq!(
            verdicts.iter().filter(|(_, v)| *v == Verdict::Healthy).count(),
            2
        );
    }

    #[test]
    fn staleness_is_relative_so_a_uniformly_behind_fleet_is_still_usable() {
        // If every endpoint is equally behind, there is nothing better to
        // compare against and the cycle is still perfectly informative.
        let snaps = vec![snap_at("a", 1_000_000), snap_at("b", 1_000_010)];
        assert!(find_stale(&snaps, 300).is_empty());
    }

    #[test]
    fn lag_against_a_stale_endpoint_is_unknown_not_healthy() {
        // Endpoint's own slot is *behind* the validator's last vote, which only
        // happens when the endpoint is stale. Saturating subtraction would give
        // lag 0 and wrongly report Healthy.
        let s = snap(
            "stale",
            1000,
            ValidatorObservation::Voting(vai("val", 1200, 5, 8)),
        );
        let v = lag_verdict(&s, "val", "val", 100, "last vote", |i| i.last_vote);
        assert!(matches!(v, Verdict::Unknown(_)), "got {v}");
    }

    #[test]
    fn lag_within_limit_is_healthy() {
        let s = snap(
            "ok",
            1000,
            ValidatorObservation::Voting(vai("val", 950, 5, 8)),
        );
        assert_eq!(
            lag_verdict(&s, "val", "val", 100, "last vote", |i| i.last_vote),
            Verdict::Healthy
        );
    }

    #[test]
    fn lag_beyond_limit_is_unhealthy() {
        let s = snap(
            "ok",
            1000,
            ValidatorObservation::Voting(vai("val", 500, 5, 8)),
        );
        assert!(matches!(
            lag_verdict(&s, "val", "val", 100, "last vote", |i| i.last_vote),
            Verdict::Unhealthy(_)
        ));
    }

    #[test]
    fn delinquency_check_says_unknown_when_validator_is_absent() {
        // "Absent" belongs to vote_account_missing. If this check returned
        // Healthy it would resolve a live delinquency incident the moment the
        // vote account dropped out of the listing.
        let s = snap("ok", 1000, ValidatorObservation::Absent);
        let v = match s.validators.get("val") {
            Some(ValidatorObservation::Absent) => Verdict::unknown("not present in vote accounts"),
            _ => unreachable!(),
        };
        assert!(matches!(v, Verdict::Unknown(_)));
    }

    mod sfdp_version {
        use super::*;
        use crate::sfdp::{Client, Floor, GossipNode, Requirement, Requirements};
        use crate::snapshot::NodeVersion;

        const ID: &str = "GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv";
        const OTHER: &str = "2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc";

        fn config() -> Config {
            Config::parse(&format!(
                "[watchtower]\ncluster = \"mainnet-beta\"\n\
                 [[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                 [[validators]]\nidentity = \"{ID}\"\nlabel = \"fox\"\n"
            ))
            .unwrap()
        }

        /// Two remote endpoints and nothing local: a validator whose own RPC
        /// port is off. bare_snapshot puts both at epoch 10.
        fn remote_only() -> Vec<Snapshot> {
            vec![bare_snapshot("a", Some(4_320_100)), bare_snapshot("b", Some(4_320_100))]
        }

        /// Floors in force at epoch 10, with Firedancer's raised at epoch 11.
        fn schedule() -> Requirements {
            let floor = |epoch, client, floor| Requirement { epoch, client, floor, inherited: true };
            let min = |s: &str| Floor::Min(semver::Version::parse(s).unwrap());
            Requirements {
                cluster: "mainnet-beta".into(),
                entries: vec![
                    floor(10, Client::Agave, min("4.4.0")),
                    floor(10, Client::Frankendancer, Floor::NotAllowed),
                    floor(10, Client::Firedancer, min("26.10.6")),
                    floor(11, Client::Firedancer, min("26.10.8")),
                ],
            }
        }

        fn gossip(identity: &str, version: &str, client_id: &str) -> HashMap<String, GossipNode> {
            HashMap::from([(
                identity.to_string(),
                GossipNode { version: version.into(), client_id: Some(client_id.into()), feature_set: None },
            )])
        }

        fn verdict(out: &[CheckOutcome], id: &str) -> Verdict {
            out.iter().find(|o| o.id == id).unwrap_or_else(|| panic!("no {id}")).verdict.clone()
        }

        fn message(v: Verdict) -> String {
            match v {
                Verdict::Unhealthy(m) | Verdict::Unknown(m) => m,
                Verdict::Healthy => panic!("healthy has no message"),
            }
        }

        /// The case this exists for: Firedancer with RPC off. The version comes
        /// from gossip and is held to Firedancer's floor, not Agave's.
        #[test]
        fn a_validator_with_no_local_rpc_is_judged_from_gossip() {
            let out = evaluate_sfdp(
                &remote_only(), &config(), Some(&schedule()), &gossip(ID, "26.10.8", "Firedancer"),
            );
            assert!(matches!(verdict(&out, "sfdp_version_critical:fox"), Verdict::Healthy));
            assert!(matches!(verdict(&out, "sfdp_version_warn:fox"), Verdict::Healthy));
        }

        #[test]
        fn firedancer_below_its_own_floor_pages() {
            let out = evaluate_sfdp(
                &remote_only(), &config(), Some(&schedule()), &gossip(ID, "26.10.5", "Firedancer"),
            );
            let m = message(verdict(&out, "sfdp_version_critical:fox"));
            assert!(m.contains("firedancer 26.10.5") && m.contains(">= 26.10.6"), "{m}");
            assert!(matches!(verdict(&out, "sfdp_version_warn:fox"), Verdict::Healthy));
        }

        /// 26.10.6 would pass any Agave floor; against Firedancer's it warns.
        #[test]
        fn firedancer_below_next_epochs_floor_warns() {
            let out = evaluate_sfdp(
                &remote_only(), &config(), Some(&schedule()), &gossip(ID, "26.10.6", "Firedancer"),
            );
            assert!(matches!(verdict(&out, "sfdp_version_critical:fox"), Verdict::Healthy));
            let m = message(verdict(&out, "sfdp_version_warn:fox"));
            assert!(m.contains("firedancer 26.10.6") && m.contains(">= 26.10.8"), "{m}");
        }

        #[test]
        fn a_client_the_program_does_not_allow_pages() {
            let out = evaluate_sfdp(
                &remote_only(), &config(), Some(&schedule()), &gossip(ID, "0.101.40300", "Frankendancer"),
            );
            let m = message(verdict(&out, "sfdp_version_critical:fox"));
            assert!(m.contains("frankendancer 0.101.40300") && m.contains("does not allow"), "{m}");
        }

        #[test]
        fn an_agave_fork_is_held_to_the_agave_floor() {
            let out = evaluate_sfdp(
                &remote_only(), &config(), Some(&schedule()), &gossip(ID, "4.3.0", "JitoLabs"),
            );
            let m = message(verdict(&out, "sfdp_version_critical:fox"));
            assert!(m.contains("agave 4.3.0") && m.contains(">= 4.4.0"), "{m}");
        }

        /// Neither gossip nor a local node knows: Unknown, never a guess.
        #[test]
        fn a_validator_nobody_reports_is_unknown() {
            let out = evaluate_sfdp(&remote_only(), &config(), Some(&schedule()), &HashMap::new());
            let v = verdict(&out, "sfdp_version_critical:fox");
            assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
            assert!(message(v).contains("gossip"));
        }

        /// Gossip can be empty for a while; the local node still answers for
        /// itself, read as Agave or Firedancer by the shape of its version.
        #[test]
        fn the_local_node_is_the_fallback() {
            let mut snaps = remote_only();
            snaps[0].identity = Some(ID.into());
            snaps[0].version = Some(NodeVersion { solana_core: "4.3.0".into(), feature_set: 0 });
            let out = evaluate_sfdp(&snaps, &config(), Some(&schedule()), &HashMap::new());
            let m = message(verdict(&out, "sfdp_version_critical:fox"));
            assert!(m.contains("agave 4.3.0"), "{m}");
        }

        /// What gossip announces outranks the local node: after a failover the
        /// identity is running somewhere else.
        #[test]
        fn gossip_outranks_the_local_node() {
            let mut snaps = remote_only();
            snaps[0].identity = Some(ID.into());
            snaps[0].version = Some(NodeVersion { solana_core: "4.3.0".into(), feature_set: 0 });
            let out = evaluate_sfdp(&snaps, &config(), Some(&schedule()), &gossip(ID, "4.4.0", "Agave"));
            assert!(matches!(verdict(&out, "sfdp_version_critical:fox"), Verdict::Healthy));
        }

        /// A local node that is some other validator says nothing about this
        /// one, and its build must not be reported as this one's.
        #[test]
        fn another_validators_local_node_is_not_evidence() {
            let mut snaps = remote_only();
            snaps[0].identity = Some(OTHER.into());
            snaps[0].version = Some(NodeVersion { solana_core: "4.3.0".into(), feature_set: 0 });
            let out = evaluate_sfdp(&snaps, &config(), Some(&schedule()), &HashMap::new());
            assert!(out.is_empty(), "{:?}", out.iter().map(|o| &o.id).collect::<Vec<_>>());
        }
    }

    mod orphans {
        use super::*;

        const ID: &str = "GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv";

        fn config(extra: &str) -> Config {
            Config::parse(&format!(
                "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"localhost\"\nurl = \"http://127.0.0.1:8899\"\nmonitor = true\n\
                 [[validators]]\nidentity = \"{ID}\"\nlabel = \"chimps-1\"\nexpected_commission = 5\n\
                 [[hosts]]\nname = \"box\"\nurl = \"http://127.0.0.1:9100/metrics\"\nmountpoints = [\"/\"]\n\
                 [[peers]]\nname = \"hub\"\nurl = \"http://10.0.0.9:9469/metrics\"\npriority = 1\n\
                 [peering]\npriority = 2\n{extra}"
            ))
            .unwrap()
        }

        /// The safety net for the retirement logic: nothing this version
        /// produces may ever be classed as orphaned, or a live alert would be
        /// "resolved" while still broken.
        #[test]
        fn every_check_this_version_produces_is_still_configured() {
            let c = config("");
            let snaps = vec![bare_snapshot("a", Some(4_320_100)), bare_snapshot("localhost", Some(4_320_100))];
            let mut out = evaluate(&snaps, &c, &mut Progress::default());
            out.extend(evaluate_nodes(&snaps, &c));
            out.extend(evaluate_sfdp(&snaps, &c, None, &HashMap::new()));
            out.extend(evaluate_peers(&[peer_status("hub", false, None)], &snaps, &c, Duration::from_secs(300), &HashMap::new(), 0));
            // Exact on purpose: a new check kind changes this count, and whoever
            // adds it must also teach still_configured about it.
            assert_eq!(out.len(), 21, "check kinds changed: update still_configured, then this count");
            for o in &out {
                assert!(still_configured(&o.id, &c), "{} is produced but would be retired", o.id);
            }
            // Disk checks need a scrape to be produced; their ids are "<kind>:<host> <mount>".
            for kind in ["disk_space_critical", "disk_space_warn", "disk_fill_critical", "disk_fill_warn",
                         "disk_inodes_critical", "disk_inodes_warn", "disk_readonly", "disk_missing"] {
                assert!(still_configured(&format!("{kind}:box /"), &c), "{kind}");
            }
            // Only a configured mountpoint can be missing.
            assert!(!still_configured("disk_missing:box /mnt/gone", &c));
        }

        /// refi-main, exactly: a firing state for a check kind this version
        /// no longer has.
        #[test]
        fn a_removed_check_kind_is_orphaned() {
            let c = config("");
            let states = ["vote_balance_critical:chimps-1".to_string(), "vote_delinquent:chimps-1".to_string()];
            assert_eq!(orphaned(states.iter(), &[], &c), vec!["vote_balance_critical:chimps-1"]);
        }

        /// Identity balance and root lag checks were removed in 1.3.0. A
        /// state saved by an older version, firing or not, must be retired so
        /// an incident it opened is resolved rather than left open -- refi-main's
        /// root_lag page was open when 1.3.0 was prepared.
        #[test]
        fn checks_removed_in_1_3_are_orphaned() {
            let c = config("");
            let states = [
                "identity_balance_critical:chimps-1".to_string(),
                "identity_balance_warn:chimps-1".to_string(),
                "root_lag:chimps-1".to_string(),
            ];
            assert_eq!(
                orphaned(states.iter(), &[], &c),
                vec!["identity_balance_critical:chimps-1", "identity_balance_warn:chimps-1", "root_lag:chimps-1"]
            );
        }

        #[test]
        fn disabled_checks_and_removed_subjects_are_orphaned() {
            let c = config("[checks.vote_lag]\nenabled = false\npending_for = \"3m\"\nseverity = \"page\"\nmax_slots = 200\n");
            let states: Vec<String> = [
                "vote_lag:chimps-1", // disabled
                "vote_delinquent:chimps-gone", // validator no longer configured
                "peer_down:old-hub", // peer no longer configured
                "disk_space_critical:oldbox /", // host no longer configured
                "node_behind:a", // endpoint not monitored
                "vote_delinquent:chimps-1", // still configured: kept
                "disk_readonly:box /mnt/gone", // host configured, mount absent this scrape: kept
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            assert_eq!(
                orphaned(states.iter(), &[], &c),
                vec!["disk_space_critical:oldbox /", "node_behind:a", "peer_down:old-hub", "vote_delinquent:chimps-gone", "vote_lag:chimps-1"]
            );
        }

        /// Present in this cycle's outcomes means alive, whatever else.
        #[test]
        fn anything_produced_this_cycle_is_never_orphaned() {
            let c = config("");
            let mut o = outcome("custom:x".into(), "t".into(), c.checks.vote_delinquent.clone(), vec![], 1);
            o.id = "custom:x".into();
            let states = ["custom:x".to_string()];
            assert!(orphaned(states.iter(), &[o], &c).is_empty());
        }
    }

    mod advisories {
        use super::*;
        use crate::node_exporter::{HostFacts, HostSnapshot, NOTHING_MATCHED};

        const ADVISORY: &str = "[[advisories]]\nid = \"CVE-2026-99288\"\nname = \"NoisyTCP\"\n\
             fixed_in = [\"6.8.0-151\"]\n\
             [advisories.mitigation]\nsysctl = \"net.ipv4.tcp_syncookies\"\nvalue = 0\n";

        fn config(extra: &str) -> Config {
            Config::parse(&format!(
                "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                 [[validators]]\nidentity = \"2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc\"\nlabel = \"v\"\n\
                 [[hosts]]\nname = \"hw\"\nurl = \"http://127.0.0.1:9100/metrics\"\n{extra}"
            ))
            .unwrap()
        }

        fn snap(release: &str, syncookies: f64, error: Option<&str>) -> HostSnapshot {
            HostSnapshot {
                host: "hw".into(),
                filesystems: HashMap::new(),
                error: error.map(str::to_string),
                facts: HostFacts {
                    kernel_release: Some(release.into()),
                    kernel_version: Some("#1-Ubuntu SMP".into()),
                    sysctls: HashMap::from([("net_ipv4_tcp_syncookies".to_string(), syncookies)]),
                    ..Default::default()
                },
            }
        }

        fn verdicts(s: HostSnapshot, c: &Config) -> Vec<(String, Verdict, Severity)> {
            evaluate_advisories(&[s], c, &Default::default())
                .into_iter()
                .map(|o| (o.id, o.verdict, o.cfg.severity))
                .collect()
        }

        #[test]
        fn each_state_fires_exactly_one_check() {
            let c = config(ADVISORY);
            let firing = |s: HostSnapshot| -> Vec<String> {
                verdicts(s, &c)
                    .into_iter()
                    .filter(|(_, v, _)| matches!(v, Verdict::Unhealthy(_)))
                    .map(|(id, _, _)| id)
                    .collect()
            };
            assert_eq!(firing(snap("6.8.0-54-generic", 1.0, None)), ["advisory_exposed:hw CVE-2026-99288"]);
            assert_eq!(firing(snap("6.8.0-54-generic", 0.0, None)), ["advisory_upgrade:hw CVE-2026-99288"]);
            assert_eq!(firing(snap("6.8.0-151-generic", 0.0, None)), ["advisory_restore:hw CVE-2026-99288"]);
            assert!(firing(snap("6.8.0-151-generic", 1.0, None)).is_empty());
        }

        /// An exporter that cannot be reached, on a host whose kernel perch
        /// has no other way to learn, must not read as exposed or as fine.
        #[test]
        fn an_unreachable_remote_exporter_is_unknown() {
            let c = config(ADVISORY);
            let mut down = snap("6.8.0-54-generic", 1.0, Some("connection refused"));
            down.facts = HostFacts::default();
            let out = verdicts(down, &c);
            // One check per advisory, so it is one "cannot be evaluated" note
            // for each rather than three.
            assert_eq!(out.len(), c.advisories.len());
            assert!(out.iter().all(|(id, v, _)| id.starts_with("advisory_exposed:")
                && matches!(v, Verdict::Unknown(m) if m.contains("unreachable"))));
        }

        /// On the machine perch runs on, the kernel is read directly, so a
        /// dead exporter (or one that matched no mountpoint) changes nothing.
        #[test]
        fn the_local_kernel_is_judged_even_with_the_exporter_down() {
            let c = config(ADVISORY);
            for err in ["connection refused", NOTHING_MATCHED] {
                let out = verdicts(snap("6.8.0-54-generic", 1.0, Some(err)), &c);
                let noisy = out.iter().find(|(id, _, _)| id == "advisory_exposed:hw CVE-2026-99288").unwrap();
                assert!(matches!(&noisy.1, Verdict::Unhealthy(_)), "{err}");
            }
        }

        /// The fleet's layout: nothing exported but the kernel, the operator
        /// applies the stopgap as root and then says so in the config.
        #[test]
        fn the_hosts_mitigated_list_is_what_clears_exposure() {
            let blind = |release: &str| {
                let mut s = snap(release, 1.0, None);
                s.facts.sysctls.clear();
                s
            };
            let firing = |c: &Config, s: HostSnapshot| -> Vec<String> {
                verdicts(s, c)
                    .into_iter()
                    .filter(|(id, v, _)| id.ends_with("CVE-2026-99288") && matches!(v, Verdict::Unhealthy(_)))
                    .map(|(id, _, _)| id)
                    .collect()
            };
            let plain = config(ADVISORY);
            let declared = Config::parse(&format!(
                "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                 [[validators]]\nidentity = \"2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc\"\nlabel = \"v\"\n\
                 [[hosts]]\nname = \"hw\"\nurl = \"http://127.0.0.1:9100/metrics\"\n\
                 mitigated = [\"CVE-2026-99288\"]\n{ADVISORY}"
            ))
            .unwrap();

            assert_eq!(firing(&plain, blind("6.8.0-54-generic")), ["advisory_exposed:hw CVE-2026-99288"]);
            assert_eq!(firing(&declared, blind("6.8.0-54-generic")), ["advisory_upgrade:hw CVE-2026-99288"]);
            assert_eq!(firing(&declared, blind("6.8.0-151-generic")), ["advisory_restore:hw CVE-2026-99288"]);
            assert!(firing(&plain, blind("6.8.0-151-generic")).is_empty());
        }

        #[test]
        fn a_loopback_host_is_this_machine_unless_told_otherwise() {
            let host = |url: &str, local: &str| {
                Config::parse(&format!(
                    "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                     [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                     [[validators]]\nidentity = \"2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc\"\n\
                     [[hosts]]\nname = \"hw\"\nurl = \"{url}\"\n{local}"
                ))
                .unwrap()
                .hosts[0]
                    .is_local()
            };
            assert!(host("http://127.0.0.1:9100/metrics", ""));
            assert!(host("http://localhost:9100/metrics", ""));
            assert!(host("http://[::1]:9100/metrics", ""));
            assert!(!host("http://10.0.0.5:9100/metrics", ""));
            assert!(!host("http://validator.internal:9100/metrics", ""));
            // A tunnel to another machine's exporter terminates on loopback.
            assert!(!host("http://127.0.0.1:19100/metrics", "local = false\n"));
            assert!(host("http://10.0.0.5:9100/metrics", "local = true\n"));
        }

        #[test]
        fn only_exposure_takes_the_configured_severity() {
            let c = config(&format!("{ADVISORY}[checks.host_advisory]\npending_for = \"1m\"\nseverity = \"page\"\n"));
            let out = verdicts(snap("6.8.0-54-generic", 1.0, None), &c);
            let sev = |kind: &str| out.iter().find(|(id, _, _)| id.starts_with(kind)).unwrap().2;
            assert_eq!(sev("advisory_exposed"), Severity::Page);
            assert_eq!(sev("advisory_upgrade"), Severity::Notify);
            assert_eq!(sev("advisory_restore"), Severity::Notify);
        }

        const NO_BUILTIN: &str = "[checks.host_advisory]\nbuiltin = false\npending_for = \"1m\"\nseverity = \"notify\"\n";

        #[test]
        fn disabled_or_empty_produces_nothing() {
            let s = || snap("6.8.0-54-generic", 1.0, None);
            assert!(verdicts(s(), &config(NO_BUILTIN)).is_empty());
            let off = config(&format!("{ADVISORY}[checks.host_advisory]\nenabled = false\npending_for = \"1m\"\nseverity = \"notify\"\n"));
            assert!(verdicts(s(), &off).is_empty());
        }

        /// A config that says nothing about advisories still tracks the ones
        /// perch ships with: that is the point of shipping them.
        #[test]
        fn the_built_in_list_applies_without_being_configured() {
            let c = config("");
            assert!(c.advisories.iter().any(|a| a.id == "CVE-2026-99288" && a.name.as_deref() == Some("NoisyTCP")));
            let out = verdicts(snap("6.8.0-54-generic", 1.0, None), &c);
            assert!(out.iter().any(|(id, _, _)| id == "advisory_exposed:hw CVE-2026-99288"));
        }

        #[test]
        fn the_config_extends_replaces_and_ignores_built_ins() {
            let builtin = config("").advisories.len();
            let ids = |c: &Config| c.advisories.iter().map(|a| a.id.clone()).collect::<Vec<_>>();

            // Extends: a new id is added after the built-ins.
            let c = config("[[advisories]]\nid = \"OURS-1\"\nfixed_in = [\"6.8.0-200\"]\n");
            assert_eq!(c.advisories.len(), builtin + 1);
            assert_eq!(ids(&c).last().map(String::as_str), Some("OURS-1"));

            // Replaces: ADVISORY reuses a built-in id with its own fixed_in.
            let c = config(ADVISORY);
            assert_eq!(c.advisories.len(), builtin);
            let a = c.advisories.iter().find(|a| a.id == "CVE-2026-99288").unwrap();
            assert_eq!(a.fixed_in, ["6.8.0-151"]);
            assert_eq!(a.tracker, None);

            // Ignores: by id, and an id that is no longer built in is not an
            // error, or retiring an entry would break configs that ignored it.
            let c = config("[checks.host_advisory]\nignore = [\"CVE-2026-99288\", \"CVE-2001-0001\"]\npending_for = \"1m\"\nseverity = \"notify\"\n");
            assert!(!ids(&c).contains(&"CVE-2026-99288".to_string()));

            // builtin = false leaves exactly what was declared.
            let c = config(&format!("[[advisories]]\nid = \"OURS-1\"\nfixed_in = [\"6.8.0-200\"]\n{NO_BUILTIN}"));
            assert_eq!(ids(&c), ["OURS-1"]);
        }

        /// Deleting an advisory from the config, once the fleet is patched,
        /// has to close whatever it left open.
        #[test]
        fn a_removed_advisory_orphans_its_states() {
            let with = config(&format!("{ADVISORY}{NO_BUILTIN}"));
            let without = config(NO_BUILTIN);
            for kind in ["advisory_exposed", "advisory_upgrade", "advisory_restore"] {
                let id = format!("{kind}:hw CVE-2026-99288");
                assert!(still_configured(&id, &with), "{id}");
                assert!(!still_configured(&id, &without), "{id}");
                assert!(!still_configured(&format!("{kind}:gone CVE-2026-99288"), &with));
            }
        }

        #[test]
        fn malformed_advisories_are_config_errors() {
            let bad = |adv: &str| {
                Config::parse(&format!(
                    "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                     [[validators]]\nidentity = \"2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc\"\n{adv}"
                ))
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
                .unwrap_err()
            };
            assert!(bad("[[advisories]]\nid = \"x\"\n").contains("exposed forever"));
            assert!(bad("[[advisories]]\nid = \"a b\"\nfixed_in = [\"6.1.5\"]\n").contains("must be letters"));
            assert!(bad("[[advisories]]\nid = \"x\"\nfixed_in = [\"soon\"]\n").contains("not a kernel version"));
            assert!(bad("[[advisories]]\nid = \"NoisyTCP\"\ntracker = \"ubuntu\"\n").contains("needs a CVE id"));
            assert!(bad("[[advisories]]\nid = \"../x\"\ntracker = \"ubuntu\"\n").contains("must be letters"));
            assert!(bad(&format!("{ADVISORY}{ADVISORY}")).contains("duplicate advisory"));
            assert!(bad("[[advisories]]\nid = \"x\"\n[advisories.mitigation]\nsysctl = \"a b\"\nvalue = 0\n")
                .contains("not a sysctl name"));
        }
    }

    mod firedancer_checks {
        use super::*;
        use crate::firedancer::{replay, turbine, vote, Metrics, Scrape, Snapshot as FdSnapshot, Tile};
        use crate::node_exporter::{HostFacts, HostSnapshot};

        const NOW: u64 = 1_795_640_848;

        /// fox-main's layout: no local RPC, a loopback node_exporter, and
        /// Firedancer's metrics on the machine's public address.
        fn config_with(node_exporter: &str, extra: &str) -> Config {
            Config::parse(&format!(
                "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                 [[validators]]\nidentity = \"2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc\"\nlabel = \"fox\"\n\
                 [[hosts]]\nname = \"hw\"\nurl = \"{node_exporter}\"\nvalidator = \"fox\"\n\
                 firedancer_url = \"http://203.0.113.7:7999/metrics\"\n{extra}"
            ))
            .unwrap()
        }

        fn config() -> Config {
            config_with("http://127.0.0.1:9100/metrics", "")
        }

        fn tile(kind: &str, running: bool, heartbeat_s: u64) -> Tile {
            Tile {
                kind: kind.into(),
                id: "0".into(),
                running,
                heartbeat_ns: Some(heartbeat_s * 1_000_000_000),
            }
        }

        /// As fox-main read on 2026-11-25, with the index at a comfortable level.
        fn healthy() -> Metrics {
            Metrics {
                vote_state: Some(vote::VOTING),
                replay_state: Some(replay::RUNNING),
                turbine_state: Some(turbine::RUNNING),
                caught_up: Some(true),
                boot_time_unix: Some(NOW - 68_910),
                tiles: vec![
                    tile("snapin", false, NOW - 68_800),
                    tile("replay", true, NOW),
                    tile("votor", true, NOW),
                ],
                accounts_used: Some(1_000_000_000),
                accounts_capacity: Some(1_300_000_000),
                accounts_disk_used_bytes: Some(447_228_086_798),
                accounts_disk_allocated_bytes: Some(584_115_552_256),
            }
        }

        fn run_with(scrape: Scrape, hosts: &[HostSnapshot], c: &Config) -> Vec<CheckOutcome> {
            evaluate_firedancer(&[FdSnapshot { host: "hw".into(), scrape }], hosts, c, NOW)
        }

        fn run(m: Metrics) -> Vec<CheckOutcome> {
            run_with(Scrape::Ok(m), &[], &config())
        }

        fn get<'a>(out: &'a [CheckOutcome], id: &str) -> &'a CheckOutcome {
            out.iter().find(|o| o.id == id).unwrap_or_else(|| {
                panic!("no {id} among {:?}", out.iter().map(|o| &o.id).collect::<Vec<_>>())
            })
        }

        fn unhealthy(out: &[CheckOutcome]) -> Vec<&str> {
            out.iter()
                .filter(|o| matches!(o.verdict, Verdict::Unhealthy(_)))
                .map(|o| o.id.as_str())
                .collect()
        }

        fn exporter(error: Option<&str>) -> HostSnapshot {
            HostSnapshot {
                host: "hw".into(),
                filesystems: HashMap::new(),
                error: error.map(str::to_string),
                facts: HostFacts::default(),
            }
        }

        #[test]
        fn a_healthy_firedancer_is_healthy_on_every_check() {
            let out = run(healthy());
            let ids: Vec<&str> = out.iter().map(|o| o.id.as_str()).collect();
            assert_eq!(
                ids,
                [
                    "firedancer_down:hw",
                    "firedancer_vote:hw",
                    "firedancer_replay:hw",
                    "firedancer_turbine:hw",
                    "firedancer_tile:hw",
                    "firedancer_accounts_critical:hw",
                    "firedancer_accounts_warn:hw",
                ]
            );
            for o in &out {
                assert_eq!(o.verdict, Verdict::Healthy, "{}", o.id);
                assert_eq!(o.owner.as_deref(), Some("fox"), "{}", o.id);
            }
        }

        #[test]
        fn each_bad_state_fires_its_own_check() {
            for (id, m) in [
                ("firedancer_vote:hw", Metrics { vote_state: Some(vote::DELINQUENT), ..healthy() }),
                ("firedancer_vote:hw", Metrics { vote_state: Some(vote::INADMISSIBLE), ..healthy() }),
                ("firedancer_replay:hw", Metrics { replay_state: Some(replay::BEHIND), ..healthy() }),
                ("firedancer_turbine:hw", Metrics { turbine_state: Some(turbine::STALLED), ..healthy() }),
            ] {
                let out = run(m);
                assert_eq!(unhealthy(&out), [id]);
                assert_eq!(get(&out, id).cfg.severity, Severity::Page);
            }
        }

        /// Repair carrying more than turbine is slow, not broken.
        #[test]
        fn repair_outpacing_turbine_is_not_an_alert() {
            let out = run(Metrics { turbine_state: Some(turbine::REPAIR_OUTPACING), ..healthy() });
            assert!(unhealthy(&out).is_empty());
        }

        /// A restart reads "behind" and "delinquent" for as long as the
        /// catch-up takes. That is a start-up, and it must neither page nor
        /// count toward "this check cannot be evaluated".
        #[test]
        fn a_firedancer_still_catching_up_is_warming_up() {
            let out = run(Metrics {
                caught_up: Some(false),
                boot_time_unix: Some(NOW - 12 * 60 - 7),
                vote_state: Some(vote::DELINQUENT),
                replay_state: Some(replay::BEHIND),
                turbine_state: Some(turbine::REPAIR_OUTPACING),
                ..healthy()
            });
            assert!(unhealthy(&out).is_empty());
            for id in ["firedancer_vote:hw", "firedancer_replay:hw"] {
                let o = get(&out, id);
                assert_eq!(o.verdict, Verdict::unknown("still catching up, 12m after it started"), "{id}");
                assert!(o.warming_up, "{id}");
            }
            // What is already fine is still reported as fine.
            assert_eq!(get(&out, "firedancer_turbine:hw").verdict, Verdict::Healthy);
        }

        #[test]
        fn a_subsystem_that_has_not_started_is_warming_up() {
            let out = run(Metrics { vote_state: Some(vote::NOT_STARTED), ..healthy() });
            let o = get(&out, "firedancer_vote:hw");
            assert!(matches!(o.verdict, Verdict::Unknown(_)), "{:?}", o.verdict);
            assert!(o.warming_up);
        }

        /// A node that does not vote has nothing to be judged on, and a build
        /// that does not export a metric has given no opinion. Neither is a
        /// check that reads Unknown for ever.
        #[test]
        fn a_disabled_or_absent_subsystem_produces_no_check() {
            let out = run(Metrics {
                vote_state: Some(vote::DISABLED),
                replay_state: None,
                accounts_capacity: None,
                tiles: Vec::new(),
                ..healthy()
            });
            let ids: Vec<&str> = out.iter().map(|o| o.id.as_str()).collect();
            assert_eq!(ids, ["firedancer_down:hw", "firedancer_turbine:hw"]);
        }

        /// A value a later Firedancer adds must not be guessed at.
        #[test]
        fn a_state_perch_does_not_know_is_unknown() {
            let out = run(Metrics { replay_state: Some(9), ..healthy() });
            let o = get(&out, "firedancer_replay:hw");
            assert!(matches!(o.verdict, Verdict::Unknown(_)), "{:?}", o.verdict);
            assert!(!o.warming_up);
        }

        #[test]
        fn a_running_tile_that_stopped_heartbeating_notifies() {
            let mut m = healthy();
            m.tiles.push(tile("execrp", true, NOW - 95));
            let out = run(m);
            assert_eq!(unhealthy(&out), ["firedancer_tile:hw"]);
            let o = get(&out, "firedancer_tile:hw");
            assert_eq!(o.cfg.severity, Severity::Notify);
            let detail = o.verdict.detail().unwrap();
            assert!(detail.contains("execrp:0 (1m 35s)"), "{detail}");
            // The snapshot loader exited a day ago and is not part of it.
            assert!(!detail.contains("snapin"), "{detail}");
        }

        /// fox-main on 2026-11-25: 1,237,922,396 of 1,300,000,000, 95.2% of
        /// Firedancer's default and growing 0.06% a day. That is every stock
        /// install on mainnet with the limit months away, so it is not yet a
        /// warning; the first bands, 90% and 97%, reminded four boxes daily.
        #[test]
        fn the_accounts_index_has_two_bands_that_never_overlap() {
            let at = |used: u64| {
                let out = run(Metrics { accounts_used: Some(used), ..healthy() });
                unhealthy(&out).into_iter().map(str::to_string).collect::<Vec<_>>()
            };
            assert!(at(1_237_922_396).is_empty());
            assert_eq!(at(1_270_000_000), ["firedancer_accounts_warn:hw"]);
            assert_eq!(at(1_290_000_000), ["firedancer_accounts_critical:hw"]);

            let out = run(Metrics { accounts_used: Some(1_270_000_000), ..healthy() });
            let o = get(&out, "firedancer_accounts_warn:hw");
            assert_eq!(o.cfg.severity, Severity::Notify);
            // It fills over weeks: one reminder a day.
            assert_eq!(o.cfg.renotify_after, Duration::from_secs(24 * 3600));
            let detail = o.verdict.detail().unwrap();
            assert!(detail.contains("97.7%") && detail.contains("1270000000 of 1300000000"), "{detail}");
            assert_eq!(get(&out, "firedancer_accounts_critical:hw").cfg.severity, Severity::Page);
        }

        /// perch is on the box, so a metrics port that does not answer is the
        /// validator process, not the network in between.
        #[test]
        fn a_silent_firedancer_on_perchs_own_machine_is_down() {
            let out = run_with(Scrape::Unreachable("connection refused".into()), &[], &config());
            // One check, not one Unknown for each of the others.
            assert_eq!(out.len(), 1);
            let o = get(&out, "firedancer_down:hw");
            assert_eq!(o.cfg.severity, Severity::Page);
            let detail = o.verdict.detail().expect("unhealthy");
            assert!(detail.contains("connection refused"), "{detail}");
        }

        /// From another machine, silence alone could be the path. It must not
        /// be able to page.
        #[test]
        fn a_silent_firedancer_on_an_unreachable_remote_machine_is_unknown() {
            let c = config_with("http://10.0.0.5:9100/metrics", "");
            for hosts in [vec![], vec![exporter(Some("operation timed out"))]] {
                let out = run_with(Scrape::Unreachable("operation timed out".into()), &hosts, &c);
                assert_eq!(out.len(), 1);
                assert!(matches!(out[0].verdict, Verdict::Unknown(_)), "{:?}", out[0].verdict);
            }
        }

        /// The same machine's node_exporter answering in the same cycle is the
        /// second source: the box and the path are fine, Firedancer is not.
        #[test]
        fn a_silent_firedancer_beside_an_answering_exporter_is_down() {
            let c = config_with("http://10.0.0.5:9100/metrics", "");
            for hosts in [
                vec![exporter(None)],
                vec![exporter(Some(crate::node_exporter::NOTHING_MATCHED))],
            ] {
                let out = run_with(Scrape::Unreachable("connection refused".into()), &hosts, &c);
                assert_eq!(unhealthy(&out), ["firedancer_down:hw"]);
            }
        }

        /// A URL pointed at node_exporter, say. A mistake in the config is
        /// never a page about the validator.
        #[test]
        fn a_page_with_no_firedancer_metrics_is_unknown() {
            let out = run_with(Scrape::Unrecognised, &[], &config());
            assert_eq!(out.len(), 1);
            assert!(matches!(out[0].verdict, Verdict::Unknown(_)), "{:?}", out[0].verdict);
        }

        #[test]
        fn disabled_checks_are_not_produced() {
            let c = config_with(
                "http://127.0.0.1:9100/metrics",
                "[checks.firedancer_state]\nenabled = false\npending_for = \"3m\"\nseverity = \"page\"\n\
                 [checks.firedancer_tile]\nenabled = false\npending_for = \"2m\"\nseverity = \"notify\"\n\
                 stale_after = \"30s\"\n",
            );
            let out = run_with(Scrape::Ok(healthy()), &[], &c);
            let ids: Vec<&str> = out.iter().map(|o| o.id.as_str()).collect();
            assert_eq!(
                ids,
                ["firedancer_down:hw", "firedancer_accounts_critical:hw", "firedancer_accounts_warn:hw"]
            );
        }

        /// The local view arrives before the cluster agrees, and names the
        /// reason. One page, and it is Firedancer's.
        #[test]
        fn firedancers_own_account_explains_the_delinquency_it_causes() {
            let mut out = run(Metrics {
                turbine_state: Some(turbine::STALLED),
                replay_state: Some(replay::BEHIND),
                vote_state: Some(vote::DELINQUENT),
                ..healthy()
            });
            for kind in ["vote_delinquent", "vote_lag", "vote_stalled"] {
                out.push(single(
                    format!("{kind}:fox"),
                    String::new(),
                    config().checks.vote_delinquent.clone(),
                    Verdict::unhealthy("x"),
                    None,
                ));
            }
            let suppressed = crate::inhibit::compute(&out);
            for id in [
                "firedancer_replay:hw",
                "firedancer_vote:hw",
                "vote_delinquent:fox",
                "vote_lag:fox",
                "vote_stalled:fox",
            ] {
                assert_eq!(suppressed.get(id).map(String::as_str), Some("firedancer_turbine:hw"), "{id}");
            }
            assert!(!suppressed.contains_key("firedancer_turbine:hw"));
        }

        #[test]
        fn a_firedancer_that_is_down_explains_the_delinquency() {
            let mut out = run_with(Scrape::Unreachable("connection refused".into()), &[], &config());
            out.push(single(
                "vote_delinquent:fox".into(),
                String::new(),
                config().checks.vote_delinquent.clone(),
                Verdict::unhealthy("x"),
                None,
            ));
            let suppressed = crate::inhibit::compute(&out);
            assert_eq!(suppressed.get("vote_delinquent:fox").map(String::as_str), Some("firedancer_down:hw"));
        }

        #[test]
        fn states_outlive_the_cycle_but_not_the_config() {
            let c = config();
            for id in [
                "firedancer_down:hw",
                "firedancer_vote:hw",
                "firedancer_replay:hw",
                "firedancer_turbine:hw",
                "firedancer_tile:hw",
                "firedancer_accounts_critical:hw",
                "firedancer_accounts_warn:hw",
            ] {
                assert!(still_configured(id, &c), "{id}");
                // A host that no longer names a Firedancer.
                assert!(!still_configured(&id.replace(":hw", ":other"), &c), "{id}");
            }
        }

        #[test]
        fn thresholds_that_cannot_work_are_refused() {
            let bad = |extra: &str| {
                Config::parse(&format!(
                    "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                     [[validators]]\nidentity = \"2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc\"\n{extra}"
                ))
                .is_err()
            };
            assert!(bad(
                "[checks.firedancer_accounts]\npending_for = \"10m\"\nseverity = \"page\"\n\
                 warn_percent = 98.0\npage_percent = 97.0\n"
            ));
            assert!(bad(
                "[checks.firedancer_tile]\npending_for = \"2m\"\nseverity = \"notify\"\nstale_after = \"0s\"\n"
            ));
            assert!(bad(
                "[[hosts]]\nname = \"hw\"\nurl = \"http://127.0.0.1:9100/metrics\"\nfiredancer_url = \"127.0.0.1:7999\"\n"
            ));
        }
    }

    mod disks_and_local_nodes {
        use super::*;
        use crate::node_exporter::{Filesystem, HostSnapshot, NOTHING_MATCHED};

        const ID: &str = "2AKKnirWVZMhnzuwqpizw9SwfZjGpRFLx2zCCNtPWpbc";

        /// chimpions-mainnet's layout: a local RPC, a loopback node_exporter
        /// that declares the validator, three monitored mountpoints.
        fn config() -> Config {
            Config::parse(&format!(
                "[[endpoints]]\nname = \"localhost\"\nurl = \"http://127.0.0.1:8899\"\nmonitor = true\n\
                 [[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[validators]]\nidentity = \"{ID}\"\nlabel = \"chimpions-mainnet\"\n\
                 [[validators]]\nidentity = \"GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv\"\nlabel = \"other\"\n\
                 [[hosts]]\nname = \"hw\"\nurl = \"http://127.0.0.1:9100/metrics\"\n\
                 mountpoints = [\"/\", \"/mnt/ledger\", \"/mnt/accounts\"]\nvalidator = \"chimpions-mainnet\"\n"
            ))
            .unwrap()
        }

        fn fs(mount: &str) -> (String, Filesystem) {
            (
                mount.to_string(),
                Filesystem {
                    device: "/dev/nvme0n1".into(),
                    mountpoint: mount.into(),
                    fstype: "ext4".into(),
                    size_bytes: 1 << 40,
                    avail_bytes: 1 << 39,
                    inodes_total: 1000,
                    inodes_free: 900,
                    readonly: false,
                },
            )
        }

        fn missing(out: &[CheckOutcome], mount: &str) -> Verdict {
            out.iter()
                .find(|o| o.id == format!("disk_missing:hw {mount}"))
                .unwrap_or_else(|| panic!("no disk_missing for {mount}"))
                .verdict
                .clone()
        }

        /// 2026-10-23 13:46: node_exporter answered, /mnt/accounts was not there.
        #[test]
        fn an_unmounted_disk_is_reported_missing() {
            let snap = HostSnapshot {
                host: "hw".into(),
                filesystems: HashMap::from([fs("/"), fs("/mnt/ledger")]),
                error: None,
                facts: Default::default(),
            };
            let out = evaluate_disk(&[snap], &config(), &mut DiskHistory::default(), 1_792_000_000);
            assert!(matches!(missing(&out, "/mnt/accounts"), Verdict::Unhealthy(m) if m.contains("not mounted")));
            assert_eq!(missing(&out, "/mnt/ledger"), Verdict::Healthy);
            let o = out.iter().find(|o| o.id == "disk_missing:hw /mnt/accounts").unwrap();
            assert_eq!(o.owner.as_deref(), Some("chimpions-mainnet"));
        }

        /// The exporter answering with none of them is every disk missing; the
        /// exporter not answering is not knowing.
        #[test]
        fn an_exporter_failure_is_unknown_but_nothing_matching_is_missing() {
            let none = HostSnapshot { host: "hw".into(), filesystems: HashMap::new(), error: Some(NOTHING_MATCHED.into()), facts: Default::default() };
            let out = evaluate_disk(&[none], &config(), &mut DiskHistory::default(), 1_792_000_000);
            assert!(matches!(missing(&out, "/mnt/ledger"), Verdict::Unhealthy(_)));
            let down = HostSnapshot { host: "hw".into(), filesystems: HashMap::new(), error: Some("connection refused".into()), facts: Default::default() };
            let out = evaluate_disk(&[down], &config(), &mut DiskHistory::default(), 1_792_000_000);
            assert!(matches!(missing(&out, "/mnt/ledger"), Verdict::Unknown(_)));
        }

        fn owner_of(snaps: &[Snapshot], c: &Config) -> Option<String> {
            evaluate_nodes(snaps, c)
                .into_iter()
                .find(|o| o.id == "node_behind:localhost")
                .unwrap()
                .owner
        }

        /// Unreachable is when it matters: no identity to go on, so the loopback
        /// host's declared validator owns it.
        #[test]
        fn an_unreachable_local_rpc_belongs_to_the_validator_on_its_host() {
            let c = config();
            let mut down = bare_snapshot("localhost", None);
            down.transient_errors.push("connection failed".into());
            let snaps = vec![down, bare_snapshot("a", Some(4_320_100))];
            assert_eq!(owner_of(&snaps, &c).as_deref(), Some("chimpions-mainnet"));
        }

        /// A node answering as an identity that is not configured is a spare,
        /// not the validator's RPC.
        #[test]
        fn a_spare_identity_owns_nothing() {
            let c = config();
            let mut spare = bare_snapshot("localhost", Some(4_320_100));
            spare.identity = Some("Spare11111111111111111111111111111111111111".into());
            assert_eq!(owner_of(&[spare, bare_snapshot("a", Some(4_320_100))], &c), None);
            let mut own = bare_snapshot("localhost", Some(4_320_100));
            own.identity = Some("GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv".into());
            assert_eq!(owner_of(&[own, bare_snapshot("a", Some(4_320_100))], &c).as_deref(), Some("other"), "its identity wins");
        }
    }

    mod alpenglow_checks {
        use super::*;
        use crate::alpenglow::{Bls, VoteAccountState};

        const ID: &str = "GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv";

        fn config(extra: &str) -> Config {
            Config::parse(&format!(
                "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                 [[validators]]\nidentity = \"{ID}\"\nlabel = \"chimps-1\"\n{extra}"
            ))
            .unwrap()
        }

        /// Epoch 10, two endpoints that agree.
        fn snaps(vote: Option<VoteAccountState>) -> Vec<Snapshot> {
            ["a", "b"]
                .iter()
                .map(|n| {
                    let mut s = bare_snapshot(n, Some(4_320_100));
                    s.epoch_info.as_mut().unwrap().epoch = 10;
                    s.epoch_info.as_mut().unwrap().slot_index = 100;
                    s.vote_rent_lamports = Some(20_000_000);
                    if let Some(v) = &vote {
                        s.vote_states.insert(ID.into(), v.clone());
                    }
                    s
                })
                .collect()
        }

        fn verdict(out: &[CheckOutcome], id: &str) -> Verdict {
            out.iter().find(|o| o.id == id).unwrap_or_else(|| panic!("no {id}")).verdict.clone()
        }

        fn vote(lamports: u64, bls: Bls) -> VoteAccountState {
            VoteAccountState {
                lamports,
                bls,
                inflation_commission_bps: Some(550),
                block_revenue_commission_bps: Some(10_000),
            }
        }

        #[test]
        fn an_underfunded_vote_account_pages() {
            let c = config("");
            let out = evaluate(&snaps(Some(vote(30_000_000, Bls::Registered))), &c, &mut Progress::default());
            let v = verdict(&out, "vote_admission_critical:chimps-1");
            assert!(matches!(&v, Verdict::Unhealthy(m) if m.contains("start of epoch 11") && m.contains("epoch 12")), "{v:?}");
        }

        /// Under Alpenglow votes cost the identity nothing, so its balance is
        /// not checked at all: only the vote account's.
        #[test]
        fn no_identity_balance_check_is_produced() {
            let c = config("");
            let out = evaluate(&snaps(Some(vote(10_000_000_000, Bls::Registered))), &c, &mut Progress::default());
            assert!(!out.iter().any(|o| o.id.starts_with("identity_balance")), "{:?}", out.iter().map(|o| &o.id).collect::<Vec<_>>());
            assert!(out.iter().any(|o| o.id == "vote_admission_critical:chimps-1"));
        }

        /// 5.5% read as the whole-percent field rounds up to 6, so a change
        /// from 5.5% to 5.9% is invisible there. Basis points see it.
        #[test]
        fn commission_is_compared_in_basis_points() {
            let c = config("expected_commission_bps = 550\nexpected_block_revenue_commission_bps = 10000\n");
            let ok = evaluate(&snaps(Some(vote(1, Bls::Registered))), &c, &mut Progress::default());
            assert_eq!(verdict(&ok, "commission_changed:chimps-1"), Verdict::Healthy);

            let mut moved = vote(1, Bls::Registered);
            moved.inflation_commission_bps = Some(590);
            let out = evaluate(&snaps(Some(moved)), &c, &mut Progress::default());
            let v = verdict(&out, "commission_changed:chimps-1");
            assert!(matches!(&v, Verdict::Unhealthy(m) if m.contains("5.9%") && m.contains("5.5%")), "{v:?}");

            let mut redirected = vote(1, Bls::Registered);
            redirected.block_revenue_commission_bps = Some(0);
            let out = evaluate(&snaps(Some(redirected)), &c, &mut Progress::default());
            assert!(matches!(verdict(&out, "commission_changed:chimps-1"), Verdict::Unhealthy(m) if m.contains("block-revenue")));
        }

        /// A spare or failover identity: no vote account, and nothing to warn
        /// about.
        #[test]
        fn a_non_voting_identity_raises_no_admission_warnings() {
            let c = config("");
            let mut snaps = snaps(None);
            for s in &mut snaps {
                s.validators.insert(ID.into(), ValidatorObservation::Absent);
            }
            let out = evaluate(&snaps, &c, &mut Progress::default());
            for id in ["vote_admission_critical:chimps-1", "vote_admission_warn:chimps-1"] {
                assert_eq!(verdict(&out, id), Verdict::Healthy, "{id}");
            }
            // ...while the missing vote account is still somebody's page.
            assert!(matches!(verdict(&out, "vote_account_missing:chimps-1"), Verdict::Unhealthy(_)));

            // With no vote account to fetch, the rent minimum is not fetched
            // either. A spare must still read Healthy, not Unknown: Unknown for
            // long enough would report the check as starved.
            for s in &mut snaps {
                s.vote_rent_lamports = None;
            }
            let out = evaluate(&snaps, &c, &mut Progress::default());
            for id in ["vote_admission_critical:chimps-1", "vote_admission_warn:chimps-1"] {
                assert_eq!(verdict(&out, id), Verdict::Healthy, "{id} without rent");
            }
        }

        #[test]
        fn both_commission_forms_at_once_is_a_config_error() {
            assert!(Config::parse(&format!(
                "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
                 [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
                 [[validators]]\nidentity = \"{ID}\"\nexpected_commission = 5\nexpected_commission_bps = 500\n"
            ))
            .is_err());
        }
    }

    #[test]
    fn progress_baseline_cycle_is_unknown() {
        let (v, updated) = Progress::advance(None, Some(500), "credits");
        assert!(matches!(v, Verdict::Unknown(_)));
        assert_eq!(updated, Some(500));
    }

    #[test]
    fn progress_detects_a_stall_and_holds_the_high_water_mark() {
        let (v, updated) = Progress::advance(Some(500), Some(500), "credits");
        assert!(matches!(v, Verdict::Unhealthy(_)));
        assert_eq!(updated, Some(500));
    }

    #[test]
    fn progress_with_no_reading_is_unknown_and_preserves_the_mark() {
        let (v, updated) = Progress::advance(Some(500), None, "credits");
        assert!(matches!(v, Verdict::Unknown(_)));
        assert_eq!(updated, Some(500), "a blind cycle must not lose the baseline");
    }

    #[test]
    fn progress_regression_from_a_stale_endpoint_does_not_lower_the_mark() {
        let (v, updated) = Progress::advance(Some(500), Some(400), "credits");
        assert!(matches!(v, Verdict::Unhealthy(_)));
        assert_eq!(updated, Some(500));
    }

    mod pool_checks {
        use super::*;
        use crate::pools::{Asset, Bond, Invoice, JpoolPosition};

        const ID: &str = "GdnSLrSSVBmCSxCC6Vy3KwkRRLAXhsFpqNHnHHTHHHvv";
        const VAULT: &str = "Fn5FbRbJzohohUBnwcAYHuQyAz89Q4VBHwsR5hZSGkDa";

        fn config(endpoints: &str, extra: &str) -> Config {
            Config::parse(&format!(
                "{endpoints}[[validators]]\nidentity = \"{ID}\"\nlabel = \"chimps-1\"\n{extra}"
            ))
            .unwrap()
        }

        fn two_providers() -> &'static str {
            "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
             [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n"
        }

        /// `unpaid` invoices owed, after two that were paid.
        fn invoices(unpaid: u64) -> Vec<Invoice> {
            (0..unpaid + 2)
                .map(|i| Invoice {
                    vault: VAULT.into(),
                    epoch: 1040 + i,
                    amount: 27_000_000,
                    outstanding: if i < 2 { 0 } else { 27_000_000 },
                })
                .collect()
        }

        fn sol_bond(lamports: u64) -> Bond {
            Bond {
                address: "DFYKzrEKHaGgRQXi5otCDByHZJZTSM69r7LicSrmiwGd".into(),
                name: "performance".into(),
                asset: Asset::Sol,
                lamports,
                slot: 1,
            }
        }

        fn snaps(
            names: &[&str],
            invoices: Option<Vec<Invoice>>,
            jpool: Option<JpoolPosition>,
        ) -> Vec<Snapshot> {
            names
                .iter()
                .map(|n| {
                    let mut s = bare_snapshot(n, Some(4_320_100));
                    s.validators.insert(ID.into(), ValidatorObservation::Voting(vai(ID, 4_320_090, 5, 5)));
                    if let Some(i) = &invoices {
                        s.vault_invoices.insert(ID.into(), Ok(i.clone()));
                    }
                    if let Some(p) = &jpool {
                        s.jpool.insert(ID.into(), Ok(p.clone()));
                    }
                    s
                })
                .collect()
        }

        fn verdict(out: &[CheckOutcome], id: &str) -> Verdict {
            out.iter().find(|o| o.id == id).unwrap_or_else(|| panic!("no {id}")).verdict.clone()
        }

        #[test]
        fn a_validator_the_vault_never_billed_is_healthy() {
            let c = config(two_providers(), "");
            let out = evaluate(&snaps(&["a", "b"], Some(vec![]), Some(JpoolPosition::default())), &c, &mut Progress::default());
            for id in ["vault_invoices_critical:chimps-1", "vault_invoices_warn:chimps-1",
                       "jpool_bond_critical:chimps-1", "jpool_bond_warn:chimps-1"] {
                assert_eq!(verdict(&out, id), Verdict::Healthy, "{id}");
            }
        }

        /// The live case: publicnode refuses program scans without a token, so
        /// only one of two providers can answer. That must not leave the check
        /// waiting forever for a second confirmation that cannot come.
        #[test]
        fn a_provider_that_refuses_scans_does_not_block_the_page() {
            let c = config(two_providers(), "");
            let mut s = snaps(&["a", "b"], Some(invoices(9)), Some(JpoolPosition::default()));
            s[1].vault_invoices.insert(ID.into(), Err("http 403 Forbidden: Indexed requests require a personal token".into()));
            s[1].jpool.insert(ID.into(), Err("http 403 Forbidden: Indexed requests require a personal token".into()));
            s[1].pools_refused = true;
            let out = evaluate(&s, &c, &mut Progress::default());
            let v = verdict(&out, "vault_invoices_critical:chimps-1");
            assert!(matches!(&v, Verdict::Unhealthy(m) if m.contains("9 unpaid")), "{v:?}");
        }

        /// A provider that merely failed this cycle still counts: one answer
        /// is not corroboration.
        #[test]
        fn a_transient_failure_still_needs_two_confirmations() {
            let c = config(two_providers(), "");
            let mut s = snaps(&["a", "b"], Some(invoices(9)), None);
            s[1].vault_invoices.insert(ID.into(), Err("timed out".into()));
            let out = evaluate(&s, &c, &mut Progress::default());
            assert!(matches!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Unknown(_)));
        }

        #[test]
        fn paid_up_is_healthy() {
            let c = config(two_providers(), "");
            let out = evaluate(&snaps(&["a", "b"], Some(invoices(0)), None), &c, &mut Progress::default());
            assert_eq!(verdict(&out, "vault_invoices_warn:chimps-1"), Verdict::Healthy);
            assert_eq!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Healthy);
        }

        #[test]
        fn five_unpaid_is_quiet() {
            let c = config(two_providers(), "");
            let out = evaluate(&snaps(&["a", "b"], Some(invoices(5)), None), &c, &mut Progress::default());
            assert_eq!(verdict(&out, "vault_invoices_warn:chimps-1"), Verdict::Healthy);
            assert_eq!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Healthy);
        }

        #[test]
        fn falling_behind_warns_and_says_how_far_removal_is() {
            let c = config(two_providers(), "");
            let out = evaluate(&snaps(&["a", "b"], Some(invoices(6)), None), &c, &mut Progress::default());
            assert_eq!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Healthy);
            let w = verdict(&out, "vault_invoices_warn:chimps-1");
            assert!(
                matches!(&w, Verdict::Unhealthy(m) if m.contains("6 unpaid") && m.contains("epochs 1042-1047")
                    && m.contains("0.1620 vSOL") && m.contains("4 more invoices")),
                "{w:?}"
            );
        }

        #[test]
        fn close_to_removal_pages_and_only_pages() {
            let c = config(two_providers(), "");
            // Eight still only warns.
            let out = evaluate(&snaps(&["a", "b"], Some(invoices(8)), None), &c, &mut Progress::default());
            assert_eq!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Healthy);
            assert!(matches!(verdict(&out, "vault_invoices_warn:chimps-1"), Verdict::Unhealthy(m) if m.contains("2 more invoices (2 epochs)")));

            let out = evaluate(&snaps(&["a", "b"], Some(invoices(9)), None), &c, &mut Progress::default());
            assert_eq!(verdict(&out, "vault_invoices_warn:chimps-1"), Verdict::Healthy, "bands do not overlap");
            assert!(matches!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Unhealthy(m) if m.contains("1 more invoice (1 epoch)")));

            let out = evaluate(&snaps(&["a", "b"], Some(invoices(10)), None), &c, &mut Progress::default());
            assert!(matches!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Unhealthy(m) if m.contains("at or past the 10")));
        }

        /// One provider failing the scan while the other reports arrears is not
        /// corroboration.
        #[test]
        fn one_endpoint_alone_cannot_fire() {
            let c = config(two_providers(), "");
            let mut s = snaps(&["a", "b"], Some(invoices(9)), None);
            s[1].vault_invoices.insert(ID.into(), Err("transient: 429".into()));
            let out = evaluate(&s, &c, &mut Progress::default());
            assert!(matches!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Unknown(_)));
        }

        /// A local node is never asked, so a validator box with one provider
        /// still reaches quorum on what the provider says.
        #[test]
        fn quorum_counts_only_endpoints_that_can_be_asked() {
            let c = config(
                "[[endpoints]]\nname = \"localhost\"\nurl = \"http://127.0.0.1:8899\"\n\
                 [[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n",
                "",
            );
            let mut s = snaps(&["localhost", "a"], Some(invoices(9)), None);
            s[0].vault_invoices.clear();
            let out = evaluate(&s, &c, &mut Progress::default());
            assert!(matches!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Unhealthy(_)));
        }

        /// Nothing can answer, so nothing is produced: a check that can only
        /// ever be Unknown would just report itself starved.
        #[test]
        fn a_config_with_only_local_endpoints_has_no_pool_checks() {
            let c = config(
                "[[endpoints]]\nname = \"localhost\"\nurl = \"http://127.0.0.1:8899\"\n",
                "[quorum]\nmin_definite = 1\nmin_confirmations = 1\n",
            );
            let out = evaluate(&snaps(&["localhost"], None, None), &c, &mut Progress::default());
            assert!(!out.iter().any(|o| o.id.starts_with("vault_") || o.id.starts_with("jpool_")));
            assert!(!still_configured("vault_invoices_warn:chimps-1", &c));
        }

        #[test]
        fn testnet_has_no_pool_checks() {
            let c = config(two_providers(), "[watchtower]\ncluster = \"testnet\"\n");
            let out = evaluate(&snaps(&["a", "b"], None, None), &c, &mut Progress::default());
            assert!(!out.iter().any(|o| o.id.starts_with("vault_") || o.id.starts_with("jpool_")));

            let c = config(two_providers(), "[watchtower]\ncluster = \"mainnet-beta\"\n");
            let out = evaluate(&snaps(&["a", "b"], Some(vec![]), Some(JpoolPosition::default())), &c, &mut Progress::default());
            assert!(out.iter().any(|o| o.id == "jpool_bond_warn:chimps-1"));
            assert!(still_configured("jpool_bond_warn:chimps-1", &c));
        }

        /// A spare has no vote account, so there is nothing to bill.
        #[test]
        fn a_spare_without_a_vote_account_is_not_unknown() {
            let c = config(two_providers(), "");
            let mut s = snaps(&["a", "b"], None, Some(JpoolPosition::default()));
            for x in &mut s {
                x.validators.insert(ID.into(), ValidatorObservation::Absent);
            }
            let out = evaluate(&s, &c, &mut Progress::default());
            assert_eq!(verdict(&out, "vault_invoices_critical:chimps-1"), Verdict::Healthy);
        }

        fn position(bonds: Vec<Bond>, stake_sol: u64) -> Option<JpoolPosition> {
            Some(JpoolPosition { bonds, pool_stake: stake_sol * 1_000_000_000 })
        }

        fn jpool(pos: Option<JpoolPosition>) -> Vec<CheckOutcome> {
            evaluate(&snaps(&["a", "b"], None, pos), &config(two_providers(), ""), &mut Progress::default())
        }

        /// Three days of hourly headroom readings ending an hour ago, from
        /// `headroom(hours_ago)` in SOL, then one evaluation now.
        fn jpool_with_history(pos: JpoolPosition, headroom: impl Fn(u64) -> f64) -> Vec<CheckOutcome> {
            let mut p = Progress::default();
            let now = unix_now();
            for hours_ago in (1..=72).rev() {
                p.record_bond_headroom(ID, now - hours_ago * 3600, (headroom(hours_ago) * 1e9) as u64);
            }
            evaluate(&snaps(&["a", "b"], None, Some(pos)), &config(two_providers(), ""), &mut p)
        }

        /// refi-main, 2026-10-19: 2.0033 SOL against a 1.9136 SOL requirement,
        /// headroom shrinking about 0.05 SOL a day. Under two days left.
        #[test]
        fn a_measured_short_runway_warns_with_the_time_left() {
            let pos = JpoolPosition { bonds: vec![sol_bond(2_003_303_804)], pool_stake: 3_827_292_431_390 };
            let out = jpool_with_history(pos, |h| 0.0897 + h as f64 / 24.0 * 0.05);
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            let w = verdict(&out, "jpool_bond_warn:chimps-1");
            assert!(
                matches!(&w, Verdict::Unhealthy(m) if m.contains("falls below in about") && m.contains("hours")
                    && m.contains("0.05") && !m.contains("only 1.")),
                "{w:?}"
            );
        }

        /// Thin but not shrinking: the 1.5x guess would warn; the measurement
        /// says there is nothing to do.
        #[test]
        fn a_thin_bond_that_is_not_shrinking_is_quiet() {
            let pos = JpoolPosition { bonds: vec![sol_bond(2_003_303_804)], pool_stake: 3_827_292_431_390 };
            let out = jpool_with_history(pos, |_| 0.0897);
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy);
        }

        /// Three times the requirement, but losing a third of it a day.
        #[test]
        fn a_thick_bond_draining_fast_warns() {
            // Requirement 1.0 SOL on 2,000 SOL of stake; bond 3.0 SOL.
            let pos = JpoolPosition { bonds: vec![sol_bond(3_000_000_000)], pool_stake: 2_000_000_000_000 };
            let out = jpool_with_history(pos, |h| 2.0 + h as f64 / 24.0 * 0.4);
            let w = verdict(&out, "jpool_bond_warn:chimps-1");
            assert!(matches!(&w, Verdict::Unhealthy(m) if m.contains("falls below in about 5 days")), "{w:?}");
        }

        /// Months of runway is not news.
        #[test]
        fn a_long_runway_is_quiet() {
            let pos = JpoolPosition { bonds: vec![sol_bond(3_000_000_000)], pool_stake: 2_000_000_000_000 };
            let out = jpool_with_history(pos, |h| 2.0 + h as f64 / 24.0 * 0.02);
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy);
        }

        /// The headroom is sampled from what the endpoints report, so a real
        /// evaluation builds the history the runway is measured from.
        #[test]
        fn evaluation_records_the_headroom() {
            let mut p = Progress::default();
            let pos = JpoolPosition { bonds: vec![sol_bond(3_000_000_000)], pool_stake: 2_000_000_000_000 };
            evaluate(&snaps(&["a", "b"], None, Some(pos)), &config(two_providers(), ""), &mut p);
            let h = p.export_bond_history();
            assert_eq!(h.get(ID).map(|h| h.len()), Some(1));
        }

        /// chimps after the epoch-1050 claim: 0.5044 SOL against 28.4 SOL of
        /// JPool stake is 35x the security requirement, but under JPool's
        /// 1 SOL minimum. A Telegram, not a page.
        #[test]
        fn a_bond_under_the_minimum_warns() {
            let out = jpool(Some(JpoolPosition { bonds: vec![sol_bond(504_393_361)], pool_stake: 28_416_459_181 }));
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            let w = verdict(&out, "jpool_bond_warn:chimps-1");
            assert!(
                matches!(&w, Verdict::Unhealthy(m) if m.contains("0.5044 SOL") && m.contains("performance")
                    && m.contains("1 SOL minimum") && !m.contains("only")),
                "{w:?}"
            );
        }

        /// 2,000 SOL of JPool stake needs a 1 SOL security bond. 0.8 SOL means
        /// health is at most 80%, whatever the off-chain performance part is.
        #[test]
        fn a_bond_below_the_security_requirement_pages() {
            let out = jpool(position(vec![sol_bond(800_000_000)], 2_000));
            let v = verdict(&out, "jpool_bond_critical:chimps-1");
            assert!(
                matches!(&v, Verdict::Unhealthy(m) if m.contains("1.0000 SOL security requirement")
                    && m.contains("2000.00 SOL") && m.contains("at most 80%")),
                "{v:?}"
            );
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy, "bands do not overlap");
        }

        /// No bond account: never set up on JPool, whatever the stake reads.
        #[test]
        fn no_bond_account_is_not_on_jpool() {
            let out = jpool(position(vec![], 1_000));
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy);
        }

        /// Above the requirement, but one bad epoch of claims from below it.
        #[test]
        fn thin_headroom_over_the_requirement_warns() {
            let out = jpool(position(vec![sol_bond(1_200_000_000)], 2_000));
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            let w = verdict(&out, "jpool_bond_warn:chimps-1");
            assert!(
                matches!(&w, Verdict::Unhealthy(m) if m.contains("only 1.20x") && !m.contains("minimum")),
                "{w:?}"
            );
        }

        #[test]
        fn a_well_covered_bond_is_quiet() {
            let out = jpool(position(vec![sol_bond(3_000_000_000)], 2_000));
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy);
        }

        /// mind-main's case: a leftover 0.63 SOL bond, and JPool delegating
        /// nothing. Not on JPool, so not under its minimum either.
        #[test]
        fn a_bond_without_pool_stake_is_not_on_jpool() {
            let out = jpool(position(vec![sol_bond(632_440_405)], 0));
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy);
        }

        /// fox-main's case: on JPool with 17 SOL of stake and a 0.74 SOL bond,
        /// under JPool's 1 SOL minimum. That still warns.
        #[test]
        fn on_jpool_under_the_minimum_still_warns() {
            let out = jpool(position(vec![sol_bond(739_250_405)], 17));
            assert_eq!(verdict(&out, "jpool_bond_critical:chimps-1"), Verdict::Healthy);
            let w = verdict(&out, "jpool_bond_warn:chimps-1");
            assert!(matches!(&w, Verdict::Unhealthy(m) if m.contains("minimum")), "{w:?}");
        }

        /// SOL and JSOL bonds count together, as JPool counts them.
        #[test]
        fn bonds_are_summed_across_products() {
            let jsol = Bond {
                address: "x".into(),
                name: "perf".into(),
                asset: Asset::Jsol { tokens: 400_000_000 },
                lamports: 551_882_341,
                slot: 1,
            };
            let out = jpool(position(vec![sol_bond(504_393_361), jsol], 28));
            assert_eq!(verdict(&out, "jpool_bond_warn:chimps-1"), Verdict::Healthy);
        }

        #[test]
        fn thresholds_out_of_order_are_a_config_error() {
            assert!(Config::parse(&format!(
                "{}[checks.vault_invoices]\npending_for = \"0s\"\nseverity = \"page\"\nwarn_unpaid = 9\npage_unpaid = 8\n",
                two_providers()
            )).is_err());
            assert!(Config::parse(&format!(
                "{}[checks.jpool_bond]\npending_for = \"0s\"\nseverity = \"page\"\nwarn_coverage = 0.5\n",
                two_providers()
            )).is_err());
        }
    }

}

#[cfg(test)]
mod credit_baseline {
    use super::*;

    /// The trap: one bad reading (u64::MAX) became the high-water mark, and no
    /// real value could ever exceed it, so the check was unhealthy forever --
    /// and the poisoned mark was persisted across restarts.
    #[test]
    fn a_counter_going_backwards_rebaselines_instead_of_stalling_forever() {
        let (v, mark) = Progress::advance(Some(u64::MAX), Some(2_514_133_823), "credits");
        assert!(matches!(v, Verdict::Unknown(_)), "got {v:?}");
        assert_eq!(mark, Some(2_514_133_823), "must adopt the real value");
        // And the next cycle is healthy again, unassisted.
        let (v2, mark2) = Progress::advance(mark, Some(2_514_200_000), "credits");
        assert_eq!(v2, Verdict::Healthy);
        assert_eq!(mark2, Some(2_514_200_000));
    }

    /// A genuine stall holds the counter equal, and must still be caught.
    /// The other half of the rule, which an existing test also guards: a small
    /// backwards step is a lagging endpoint and must not lower the mark.
    #[test]
    fn a_small_regression_is_lag_and_holds_the_mark() {
        let (v, mark) = Progress::advance(Some(5_000_000), Some(4_999_000), "credits");
        assert!(matches!(v, Verdict::Unhealthy(_)), "got {v:?}");
        assert_eq!(mark, Some(5_000_000), "lag must not lower the high-water mark");
    }

    #[test]
    fn an_equal_counter_is_still_a_stall() {
        let (v, mark) = Progress::advance(Some(500), Some(500), "credits");
        assert!(matches!(v, Verdict::Unhealthy(_)), "got {v:?}");
        assert_eq!(mark, Some(500));
    }

    #[test]
    fn normal_advance_is_healthy() {
        let (v, mark) = Progress::advance(Some(500), Some(600), "credits");
        assert_eq!(v, Verdict::Healthy);
        assert_eq!(mark, Some(600));
    }
}

#[cfg(test)]
mod credit_rate {
    use super::*;
    use crate::creditrate::{Assessment, Reading};
    use crate::snapshot::{BlockProduction, EpochInfo, VoteAccountInfo};

    const ID: &str = "MFLKSo4XDfrBf4FByx76zYM2dXSWcigag7ec2bCHTR4";

    fn config() -> Config {
        Config::parse(&format!(
            "[[endpoints]]\nname = \"a\"\nurl = \"https://a.example\"\n\
             [[endpoints]]\nname = \"b\"\nurl = \"https://b.example\"\n\
             [[validators]]\nidentity = \"{ID}\"\nlabel = \"mind-main\"\n"
        ))
        .unwrap()
    }

    fn snapshot(name: &str, slot: u64, credits: u64, leader_slots: Option<u64>) -> Snapshot {
        let info = VoteAccountInfo {
            vote_pubkey: "vote".into(),
            node_pubkey: ID.into(),
            activated_stake: 73_000_000_000_000,
            commission: 0,
            last_vote: slot,
            epoch_credits: vec![(1120, credits, credits.saturating_sub(1_000))],
        };
        Snapshot {
            endpoint: name.into(),
            version: None,
            identity: None,
            epoch_info: Some(EpochInfo {
                absolute_slot: slot,
                epoch: 1120,
                slot_index: 1,
                slots_in_epoch: 432_000,
            }),
            validators: HashMap::from([(ID.to_string(), ValidatorObservation::Voting(info))]),
            vote_rent_lamports: None,
            vote_states: HashMap::new(),
            vote_income: HashMap::new(),
            vault_invoices: HashMap::new(),
            jpool: HashMap::new(),
            pools_refused: false,
            block_production: leader_slots
                .map(|l| (ID.to_string(), BlockProduction { leader_slots: l, blocks_produced: l }))
                .into_iter()
                .collect(),
            cluster_stake: None,
            transient_errors: vec![],
            config_errors: vec![],
        }
    }

    fn verdict_of<'a>(out: &'a [CheckOutcome], id: &str) -> &'a Verdict {
        &out.iter().find(|o| o.id == id).unwrap_or_else(|| panic!("no {id}")).verdict
    }

    /// The endpoint that has seen more credits is the one read, and the slot
    /// is its own, not the highest slot any endpoint reported.
    #[test]
    fn credits_and_slot_are_read_from_the_same_endpoint() {
        let snaps = vec![
            snapshot("a", 480_000_300, 9_000_000, Some(8)),
            snapshot("b", 480_000_310, 8_999_000, None),
        ];
        let r = credit_reading(&snaps, &HashMap::new(), ID).unwrap();
        assert_eq!(
            r,
            Reading {
                slot: 480_000_300,
                credits: 9_000_000,
                stake_lamports: 73_000_000_000_000,
                leader_slots: Some(8),
            }
        );
    }

    #[test]
    fn a_stale_endpoint_is_not_read() {
        let snaps = vec![snapshot("a", 480_000_300, 9_000_000, None)];
        let stale = HashMap::from([("a".to_string(), 5_000)]);
        assert_eq!(credit_reading(&snaps, &stale, ID), None);
    }

    /// mind-main on 2026-12-20: 35% down. Past the paging threshold, so the
    /// page is the only alert; the warning band stays quiet beside it.
    #[test]
    fn a_drop_past_the_paging_threshold_is_the_critical_check_alone() {
        let c = config();
        let out = credit_rate_outcomes(
            "mind-main",
            &c.checks.vote_credit_rate,
            Assessment::Measured { recent: 0.1072, baseline: 0.165, drop_percent: 35.0 },
        );
        let Verdict::Unhealthy(detail) = verdict_of(&out, "vote_credit_rate_critical:mind-main") else {
            panic!("the critical band must fire");
        };
        assert!(detail.contains("35% fewer vote credits"), "{detail}");
        assert!(detail.contains("0.1072") && detail.contains("0.1650"), "{detail}");
        assert_eq!(verdict_of(&out, "vote_credit_rate_warn:mind-main"), &Verdict::Healthy);
        let critical = out.iter().find(|o| o.id.starts_with("vote_credit_rate_critical")).unwrap();
        let warn = out.iter().find(|o| o.id.starts_with("vote_credit_rate_warn")).unwrap();
        assert_eq!(critical.cfg.severity, Severity::Page);
        assert_eq!(warn.cfg.severity, Severity::Notify);
    }

    #[test]
    fn a_smaller_drop_is_the_warning_alone() {
        let c = config();
        let out = credit_rate_outcomes(
            "mind-main",
            &c.checks.vote_credit_rate,
            Assessment::Measured { recent: 0.125, baseline: 0.165, drop_percent: 24.0 },
        );
        assert_eq!(verdict_of(&out, "vote_credit_rate_critical:mind-main"), &Verdict::Healthy);
        assert!(matches!(verdict_of(&out, "vote_credit_rate_warn:mind-main"), Verdict::Unhealthy(_)));
    }

    /// 2026-12-14: the whole cluster earned up to 18% less for half an hour.
    /// That is not this validator's news, and the default must not report it.
    #[test]
    fn a_dip_the_size_of_a_cluster_wide_one_is_healthy_by_default() {
        let c = config();
        let out = credit_rate_outcomes(
            "mind-main",
            &c.checks.vote_credit_rate,
            Assessment::Measured { recent: 0.1353, baseline: 0.165, drop_percent: 18.0 },
        );
        assert!(out.iter().all(|o| o.verdict == Verdict::Healthy), "{out:?}");
    }

    #[test]
    fn earning_more_than_the_baseline_is_healthy() {
        let c = config();
        let out = credit_rate_outcomes(
            "mind-main",
            &c.checks.vote_credit_rate,
            Assessment::Measured { recent: 0.18, baseline: 0.165, drop_percent: -9.0 },
        );
        assert!(out.iter().all(|o| o.verdict == Verdict::Healthy), "{out:?}");
    }

    /// A fresh install has no baseline for 45 minutes. That is warm-up, and
    /// must not trip the "cannot be evaluated" alarm.
    #[test]
    fn building_the_baseline_is_warm_up_not_starvation() {
        let c = config();
        let out = credit_rate_outcomes(
            "mind-main",
            &c.checks.vote_credit_rate,
            Assessment::Warming { have: 2, need: 6 },
        );
        assert_eq!(out.len(), 2);
        for o in &out {
            assert!(matches!(o.verdict, Verdict::Unknown(_)), "{o:?}");
            assert!(o.warming_up, "{o:?}");
        }
    }

    #[test]
    fn nothing_to_measure_is_healthy_and_left_to_the_other_checks() {
        let c = config();
        let out = credit_rate_outcomes("mind-main", &c.checks.vote_credit_rate, Assessment::Idle);
        assert!(out.iter().all(|o| o.verdict == Verdict::Healthy && !o.warming_up), "{out:?}");
    }

    #[test]
    fn evaluate_reports_both_bands_and_keeps_history_per_validator() {
        let c = config();
        let mut progress = Progress::default();
        let snaps = vec![snapshot("a", 480_000_300, 9_000_000, Some(0))];
        let out = evaluate(&snaps, &c, &mut progress);
        for id in ["vote_credit_rate_critical:mind-main", "vote_credit_rate_warn:mind-main"] {
            assert!(matches!(verdict_of(&out, id), Verdict::Unknown(_)), "{id}");
            assert!(still_configured(id, &c), "{id}");
        }
        assert!(progress.export_credit_rates().contains_key(ID));
        assert_eq!(progress.credit_rates().get(ID), Some(&(None, None)));
    }

    #[test]
    fn disabled_it_reports_nothing() {
        let mut c = config();
        c.checks.vote_credit_rate.base.enabled = false;
        let snaps = vec![snapshot("a", 480_000_300, 9_000_000, Some(0))];
        let out = evaluate(&snaps, &c, &mut Progress::default());
        assert!(!out.iter().any(|o| o.id.starts_with("vote_credit_rate")), "{out:?}");
        assert!(!still_configured("vote_credit_rate_warn:mind-main", &c));
    }

    #[test]
    fn a_cluster_restart_forgets_the_rate_history() {
        let c = config();
        let mut progress = Progress::default();
        evaluate(&[snapshot("a", 480_000_300, 9_000_000, Some(0))], &c, &mut progress);
        progress.rebaseline_after_cluster_restart();
        assert!(progress.export_credit_rates().is_empty());
    }
}
