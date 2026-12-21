//! Prometheus exposition over a minimal HTTP server.
//!
//! Alerts tell you something is wrong now; metrics tell you what the hours
//! before it looked like. They also make the watchtower's own behaviour
//! reviewable -- which endpoints are actually reliable, how close checks come to
//! their thresholds without crossing -- which is how you tune hold-downs on
//! evidence instead of on a hunch.
//!
//! Hand-rolled rather than pulling in a metrics crate and an HTTP framework: one
//! endpoint serving one text format does not justify the dependency surface.

use crate::{
    checks::{split_disk_key, CheckOutcome, DiskHistory},
    fillrate::Projection,
    node_exporter::HostSnapshot,
    notify::NotifyCounts,
    peer::PeerStatus,
    snapshot::{lamports_to_sol, Snapshot},
    state::CheckState,
    verdict::Verdict,
};
use anyhow::Result;
use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tracing::info;

#[derive(Debug, Default, Clone)]
pub struct EndpointHealth {
    pub cycles: u64,
    pub usable: u64,
    pub transient_errors: u64,
    pub config_errors: u64,
}

impl EndpointHealth {
    pub fn success_rate(&self) -> f64 {
        if self.cycles == 0 {
            return 0.0;
        }
        self.usable as f64 * 100.0 / self.cycles as f64
    }
}

/// Holds the most recently rendered exposition. Rendering happens once per
/// cycle; scrapes just read the string, so a scrape can never block a cycle.
#[derive(Clone)]
pub struct Metrics {
    body: Arc<RwLock<String>>,
    html: Arc<RwLock<String>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            body: Arc::new(RwLock::new(String::from(
                "# perch has not completed a cycle yet\n",
            ))),
            html: Arc::new(RwLock::new(String::from(
                "<!doctype html><title>perch</title><body style=\"font-family:monospace\">Starting up; no cycle completed yet.",
            ))),
        }
    }

    pub fn set(&self, rendered: String) {
        if let Ok(mut b) = self.body.write() {
            *b = rendered;
        }
    }

    pub fn set_html(&self, rendered: String) {
        if let Ok(mut b) = self.html.write() {
            *b = rendered;
        }
    }

    fn get_html(&self) -> String {
        self.html
            .read()
            .map(|b| b.clone())
            .unwrap_or_else(|_| "<!doctype html><title>perch</title>unavailable".into())
    }

    fn get(&self) -> String {
        self.body
            .read()
            .map(|b| b.clone())
            .unwrap_or_else(|_| "# metrics unavailable\n".into())
    }

    pub async fn serve(&self, addr: &str) -> Result<()> {
        let listener = TcpListener::bind(addr).await?;
        let bound = listener.local_addr()?;
        info!("metrics listening on http://{bound}/metrics");

        let body = self.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    continue;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    // A client that connects and sends nothing must not hold a
                    // task and a descriptor forever.
                    let read = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf)).await;
                    let Ok(Ok(n)) = read else {
                        return;
                    };
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();

                    let (status, content_type, payload) = match path.as_str() {
                        "/metrics" => (
                            "200 OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            body.get(),
                        ),
                        "/" => (
                            "200 OK",
                            "text/html; charset=utf-8",
                            body.get_html(),
                        ),
                        _ => ("404 Not Found", "text/plain; charset=utf-8", String::new()),
                    };

                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.flush().await;
                });
            }
        });
        Ok(())
    }
}

/// Prometheus label values may not contain a raw backslash, quote or newline.
/// Validator labels are operator-supplied, so this is not hypothetical.
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Exposition {
    out: String,
}

impl Exposition {
    fn new() -> Self {
        Self { out: String::new() }
    }

    fn metric(&mut self, name: &str, help: &str, kind: &str) -> &mut Self {
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
        self
    }

    fn value(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        if labels.is_empty() {
            let _ = writeln!(self.out, "{name} {value}");
            return;
        }
        let rendered: Vec<String> = labels
            .iter()
            .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
            .collect();
        let _ = writeln!(self.out, "{name}{{{}}} {value}", rendered.join(","));
    }
}

pub struct CycleReport<'a> {
    pub snapshots: &'a [Snapshot],
    pub host_snapshots: &'a [HostSnapshot],
    pub firedancer_snapshots: &'a [crate::firedancer::Snapshot],
    pub peers: &'a [PeerStatus],
    /// Peer name -> unix deadline of the maintenance window it declared, as
    /// this instance remembers it.
    pub peer_maintenance: &'a HashMap<String, u64>,
    pub is_owner: bool,
    pub disk: &'a DiskHistory,
    pub outcomes: &'a [CheckOutcome],
    pub states: &'a HashMap<String, CheckState>,
    pub endpoint_health: &'a HashMap<String, EndpointHealth>,
    pub suppressed: &'a HashMap<String, String>,
    pub visible: bool,
    pub silenced: bool,
    pub cycle_duration: Duration,
    pub unix_time: u64,
    /// Unix deadline of an active maintenance window, or 0.
    pub maintenance_until: u64,
    /// Share of stake a validator waiting for supermajority sees in gossip,
    /// during a cluster-restart window.
    pub restart_gossip_percent: Option<f64>,
    /// Unix time this process started. Lets a peer distinguish "has not cycled
    /// yet because it just booted" from "has not cycled because it is wedged".
    pub start_time: u64,
    /// Delivery counters for the notification channels themselves.
    pub notify: NotifyCounts,
    /// Clean cycles banked toward auto-resuming an `auto` maintenance window.
    pub maintenance_streak: u32,
    /// An `auto` window is armed but the validator has not gone unhealthy yet --
    /// the operator has armed it and not started the work.
    pub maintenance_awaiting_work: bool,
    /// `[watchtower] name`, and the cluster it is pinned to ("unpinned" if not).
    /// Exported so a dashboard can label and group instances without the
    /// operator having to add relabeling rules to Prometheus.
    pub watchtower_name: &'a str,
    pub solana_cluster: &'a str,
    /// Identity pubkey -> configured label, so graphs say "chimps-1" rather
    /// than a 44-character key.
    pub validator_labels: &'a HashMap<String, String>,
    /// What the watched validators announce in gossip, by identity.
    pub gossip: &'a HashMap<String, crate::sfdp::GossipNode>,
    /// Which checks are this instance's own to show as firing.
    pub alerting: crate::config::Alerting,
    /// `checks.jpool_bond.security_sol_per_1000`, to export the requirement.
    pub jpool_security_sol_per_1000: f64,
    /// Identity -> `(recent, baseline)` vote credits per slot per staked SOL.
    pub credit_rates: &'a HashMap<String, (Option<f64>, Option<f64>)>,
}

pub fn render(r: &CycleReport<'_>) -> String {
    let mut e = Exposition::new();

    // `solana_cluster`, not `cluster`: Prometheus setups commonly attach their
    // own `cluster` target label, and a clash would rename ours out of reach.
    e.metric(
        "perch_watchtower_info",
        "This instance's [watchtower] name and the Solana cluster it watches. Always 1.",
        "gauge",
    );
    e.value(
        "perch_watchtower_info",
        &[("name", r.watchtower_name), ("solana_cluster", r.solana_cluster)],
        1.0,
    );

    e.metric("perch_build_info", "Build information", "gauge");
    e.value(
        "perch_build_info",
        &[
            ("version", env!("CARGO_PKG_VERSION")),
            ("commit", crate::COMMIT),
        ],
        1.0,
    );

    // The watchtower watching its own mouth. Every other metric here describes
    // the validators; these describe whether anything said about them can
    // actually leave the box.
    // Makes the auto-resume legible instead of a black box: you can see whether
    // a window is still waiting for the work to start, or counting clean cycles.
    e.metric(
        "perch_maintenance_healthy_streak",
        "Consecutive clean cycles banked toward auto-resuming maintenance (2 resumes)",
        "gauge",
    );
    e.value(
        "perch_maintenance_healthy_streak",
        &[],
        r.maintenance_streak as f64,
    );
    e.metric(
        "perch_maintenance_awaiting_work",
        "1 when an auto maintenance window is armed but the work has not started yet",
        "gauge",
    );
    e.value(
        "perch_maintenance_awaiting_work",
        &[],
        r.maintenance_awaiting_work as u8 as f64,
    );

    // The version each box's validator is running. A local endpoint answers
    // for its own node. Where there is none -- Firedancer with its RPC port
    // off -- the version the validator announces in gossip stands in, under
    // endpoint="gossip". Never both: with a local node, gossip would also
    // describe validators this box only watches, and a hub would list every
    // build in the fleet as its own.
    e.metric(
        "perch_node_version",
        "Validator software, from a local endpoint or else from gossip. Always 1; read the labels.",
        "gauge",
    );
    let mut local_version = false;
    for s in r.snapshots {
        if let Some(v) = &s.version {
            local_version = true;
            let fs = v.feature_set.to_string();
            e.value(
                "perch_node_version",
                &[
                    ("endpoint", s.endpoint.as_str()),
                    ("version", v.solana_core.as_str()),
                    ("feature_set", fs.as_str()),
                ],
                1.0,
            );
        }
    }
    if !local_version {
        let mut announced: Vec<(&String, &crate::sfdp::GossipNode)> = r
            .gossip
            .iter()
            .filter_map(|(id, node)| r.validator_labels.get(id).map(|label| (label, node)))
            .collect();
        announced.sort_by_key(|(label, _)| label.as_str());
        for (label, node) in announced {
            let fs = node.feature_set.unwrap_or(0).to_string();
            e.value(
                "perch_node_version",
                &[
                    ("endpoint", "gossip"),
                    ("version", node.version.as_str()),
                    ("feature_set", fs.as_str()),
                    ("validator", label.as_str()),
                ],
                1.0,
            );
        }
    }

    e.metric(
        "perch_notify_deliveries_total",
        "Notifications delivered successfully, by channel",
        "counter",
    );
    e.metric(
        "perch_notify_failures_total",
        "Notifications that failed every retry and were lost, by channel",
        "counter",
    );
    e.metric(
        "perch_notify_last_success_timestamp_seconds",
        "Unix time of the last successful delivery, by channel (0 if never)",
        "gauge",
    );
    e.metric(
        "perch_notify_self_test_failures_total",
        "Scheduled notification self-tests that failed, by channel",
        "counter",
    );
    e.metric(
        "perch_notify_self_test_timestamp_seconds",
        "Unix time of the last successful self-test, by channel (0 if never)",
        "gauge",
    );
    for (channel, c) in [
        ("pagerduty", r.notify.pagerduty),
        ("telegram", r.notify.telegram),
    ] {
        let at = [("channel", channel)];
        e.value("perch_notify_deliveries_total", &at, c.delivered as f64);
        e.value("perch_notify_failures_total", &at, c.failed as f64);
        e.value(
            "perch_notify_last_success_timestamp_seconds",
            &at,
            c.last_success_unix as f64,
        );
        e.value(
            "perch_notify_self_test_failures_total",
            &at,
            c.self_test_failed as f64,
        );
        e.value(
            "perch_notify_self_test_timestamp_seconds",
            &at,
            c.last_self_test_unix as f64,
        );
    }

    e.metric(
        "perch_visible",
        "1 when enough endpoints answered for checks to be evaluated",
        "gauge",
    );
    e.value("perch_visible", &[], r.visible as u8 as f64);

    e.metric(
        "perch_alerting_owner",
        "1 when this instance is the one responsible for notifying",
        "gauge",
    );
    e.value("perch_alerting_owner", &[], r.is_owner as u8 as f64);

    e.metric(
        "perch_maintenance_until_seconds",
        "Unix deadline of a declared maintenance window, or 0 if none. Peers remember this, so a box that reboots during planned work does not get reported as a dead machine.",
        "gauge",
    );
    e.value(
        "perch_maintenance_until_seconds",
        &[],
        r.maintenance_until as f64,
    );

    if let Some(p) = r.restart_gossip_percent {
        e.metric(
            "perch_cluster_restart_gossip_stake_percent",
            "During a cluster restart, the share of activated stake the waiting validator sees in gossip; it starts at 80",
            "gauge",
        );
        e.value("perch_cluster_restart_gossip_stake_percent", &[], p);
    }

    e.metric(
        "perch_silenced",
        "1 while a silence file is suppressing paging",
        "gauge",
    );
    e.value("perch_silenced", &[], r.silenced as u8 as f64);

    e.metric(
        "perch_start_timestamp_seconds",
        "Unix time this process started",
        "gauge",
    );
    e.value("perch_start_timestamp_seconds", &[], r.start_time as f64);

    e.metric(
        "perch_last_cycle_timestamp_seconds",
        "Unix time the last cycle completed",
        "gauge",
    );
    e.value(
        "perch_last_cycle_timestamp_seconds",
        &[],
        r.unix_time as f64,
    );

    e.metric(
        "perch_cycle_duration_seconds",
        "Wall time taken by the last probe cycle",
        "gauge",
    );
    e.value(
        "perch_cycle_duration_seconds",
        &[],
        r.cycle_duration.as_secs_f64(),
    );

    // --- endpoints ---
    e.metric(
        "perch_endpoint_usable",
        "1 when the endpoint returned a usable answer in the last cycle",
        "gauge",
    );
    for s in r.snapshots {
        e.value(
            "perch_endpoint_usable",
            &[("endpoint", &s.endpoint)],
            s.is_usable() as u8 as f64,
        );
    }

    e.metric(
        "perch_endpoint_slot",
        "Cluster slot as reported by each endpoint",
        "gauge",
    );
    for s in r.snapshots {
        if let Some(info) = &s.epoch_info {
            e.value(
                "perch_endpoint_slot",
                &[("endpoint", &s.endpoint)],
                info.absolute_slot as f64,
            );
        }
    }

    e.metric(
        "perch_endpoint_transient_errors_total",
        "Transient RPC errors seen since the last reliability digest",
        "counter",
    );
    e.metric(
        "perch_endpoint_config_errors_total",
        "Config-level RPC errors (bad key, wrong URL, unsupported plan)",
        "counter",
    );
    for (name, h) in r.endpoint_health {
        e.value(
            "perch_endpoint_transient_errors_total",
            &[("endpoint", name)],
            h.transient_errors as f64,
        );
        e.value(
            "perch_endpoint_config_errors_total",
            &[("endpoint", name)],
            h.config_errors as f64,
        );
    }

    // --- checks ---
    // The verdict gauge is the one to graph: it makes "we could not tell"
    // visible as its own state rather than collapsing it into healthy.
    e.metric(
        "perch_check_verdict",
        "Last verdict per check: 1 healthy, 0 unhealthy, -1 unknown",
        "gauge",
    );
    e.metric(
        "perch_check_firing",
        "1 when the check has crossed its hold-down and alerted",
        "gauge",
    );
    e.metric(
        "perch_check_unhealthy_seconds",
        "Observed time the check has been confirmed unhealthy",
        "gauge",
    );
    e.metric(
        "perch_check_pending_for_seconds",
        "Configured hold-down before the check may fire",
        "gauge",
    );
    e.metric(
        "perch_check_suppressed",
        "1 when the check is inhibited by a broader failure",
        "gauge",
    );
    e.metric(
        "perch_check_confirmations",
        "Endpoints independently reporting this check unhealthy",
        "gauge",
    );

    for o in r.outcomes {
        // A `peers` hub's validator checks are observation, not its own.
        if !r.alerting.owns_check(&o.id) {
            continue;
        }
        let labels = [("check", o.id.as_str())];
        let verdict = match &o.verdict {
            Verdict::Healthy => 1.0,
            Verdict::Unhealthy(_) => 0.0,
            Verdict::Unknown(_) => -1.0,
        };
        e.value("perch_check_verdict", &labels, verdict);
        e.value(
            "perch_check_confirmations",
            &labels,
            o.tally.unhealthy as f64,
        );
        e.value(
            "perch_check_pending_for_seconds",
            &labels,
            o.cfg.pending_for.as_secs_f64(),
        );
        e.value(
            "perch_check_suppressed",
            &labels,
            r.suppressed.contains_key(&o.id) as u8 as f64,
        );
        if let Some(state) = r.states.get(&o.id) {
            e.value(
                "perch_check_firing",
                &labels,
                state.is_firing() as u8 as f64,
            );
            e.value(
                "perch_check_unhealthy_seconds",
                &labels,
                state.unhealthy_for().as_secs_f64(),
            );
        }
    }

    // --- validators ---
    // Taken as the best value any endpoint reported, matching how the checks
    // themselves read progress.
    e.metric(
        "perch_validator_last_vote_slot",
        "Highest last-vote slot reported for the validator",
        "gauge",
    );
    e.metric(
        "perch_validator_credits",
        "Highest cumulative vote credits reported for the validator",
        "gauge",
    );
    e.metric(
        "perch_validator_credit_rate",
        "Vote credits earned per slot per staked SOL outside the validator's own leader slots, median over the recent window",
        "gauge",
    );
    e.metric(
        "perch_validator_credit_rate_baseline",
        "The same rate over the baseline window before it; vote_credit_rate compares the two",
        "gauge",
    );
    e.metric(
        "perch_validator_delinquent",
        "1 when any endpoint reported the validator delinquent",
        "gauge",
    );
    e.metric(
        "perch_validator_leader_slots",
        "Leader slots assigned this epoch",
        "gauge",
    );
    e.metric(
        "perch_validator_blocks_produced",
        "Blocks produced this epoch",
        "gauge",
    );
    e.metric(
        "perch_validator_skip_percent",
        "Percentage of assigned leader slots that produced no block",
        "gauge",
    );

    // --- Alpenglow admission ---
    // From the most advanced endpoint that reported the feature accounts.
    let alpenglow = r
        .snapshots
        .iter()
        .filter_map(|s| Some((s.vote_rent_lamports?, crate::checks::position(s)?)))
        .filter(|(_, p)| p.slots_in_epoch > 0)
        .max_by_key(|(_, p)| p.absolute_slot);
    e.metric(
        "perch_vat_per_epoch_sol",
        "Validator Admission Ticket burned from each vote account per epoch",
        "gauge",
    );
    e.metric(
        "perch_vote_account_minimum_sol",
        "Balance a vote account must hold at the next epoch boundary to be admitted (rent-exempt plus one VAT)",
        "gauge",
    );
    if let Some((rent, pos)) = alpenglow {
        let req = crate::alpenglow::requirement(rent, &pos);
        e.value("perch_vat_per_epoch_sol", &[], lamports_to_sol(req.vat_lamports));
        e.value("perch_vote_account_minimum_sol", &[], lamports_to_sol(req.minimum_lamports()));
    }
    e.metric(
        "perch_validator_vote_account_balance_sol",
        "Vote account balance in SOL. It pays the VAT every epoch.",
        "gauge",
    );
    e.metric(
        "perch_validator_vote_income_sol",
        "Commission paid into the vote account for the last completed epoch; absent when no endpoint keeps that history",
        "gauge",
    );
    e.metric(
        "perch_validator_vote_net_sol_per_epoch",
        "Commission income minus VAT per epoch. Negative is a vote account that drains.",
        "gauge",
    );
    e.metric(
        "perch_validator_vote_runway_epochs",
        "Epoch boundaries the vote account still passes at its current net drain; absent when it is not draining",
        "gauge",
    );
    e.metric(
        "perch_validator_bls_registered",
        "1 when the vote account has a BLS public key, 0 when it does not; absent when no endpoint reports it",
        "gauge",
    );

    e.metric(
        "perch_validator_vault_unpaid_invoices",
        "Unpaid Vault invoices in the vault where the validator is furthest behind; absent when no endpoint was asked",
        "gauge",
    );
    e.metric(
        "perch_validator_vault_owed_vsol",
        "vSOL owed on those unpaid Vault invoices",
        "gauge",
    );
    e.metric(
        "perch_validator_jpool_stake_sol",
        "Stake the JPool pool delegates to the validator, direct stake included; absent when not in JPool",
        "gauge",
    );
    e.metric(
        "perch_validator_jpool_security_requirement_sol",
        "Security part of JPool's bond requirement, 0.5 SOL per 1,000 SOL of JPool stake by default; JPool's off-chain APY-shortfall part comes on top",
        "gauge",
    );
    e.metric(
        "perch_validator_jpool_bond_sol",
        "JPool bond per bond product, SOL-equivalent (JSOL at the pool rate); absent when the validator has none",
        "gauge",
    );

    let mut identities: Vec<&String> = r
        .snapshots
        .iter()
        .flat_map(|s| s.validators.keys())
        .collect();
    identities.sort();
    identities.dedup();

    for identity in identities {
        let label = r
            .validator_labels
            .get(identity)
            .map(String::as_str)
            .unwrap_or(identity.as_str());
        let labels = [("identity", identity.as_str()), ("validator", label)];
        let infos: Vec<_> = r
            .snapshots
            .iter()
            .filter_map(|s| s.validators.get(identity))
            .collect();

        if let Some(v) = infos.iter().filter_map(|o| o.info()).map(|i| i.last_vote).max() {
            e.value("perch_validator_last_vote_slot", &labels, v as f64);
        }
        if let Some(v) = infos
            .iter()
            .filter_map(|o| o.info())
            .map(|i| i.total_credits())
            .max()
        {
            e.value("perch_validator_credits", &labels, v as f64);
        }
        if let Some((recent, baseline)) = r.credit_rates.get(identity) {
            if let Some(v) = recent {
                e.value("perch_validator_credit_rate", &labels, *v);
            }
            if let Some(v) = baseline {
                e.value("perch_validator_credit_rate_baseline", &labels, *v);
            }
        }
        let delinquent = infos.iter().any(|o| {
            matches!(o, crate::snapshot::ValidatorObservation::Delinquent(_))
        });
        e.value(
            "perch_validator_delinquent",
            &labels,
            delinquent as u8 as f64,
        );

        if let Some(bp) = r
            .snapshots
            .iter()
            .filter_map(|s| s.block_production.get(identity))
            .max_by_key(|b| b.leader_slots)
        {
            e.value(
                "perch_validator_leader_slots",
                &labels,
                bp.leader_slots as f64,
            );
            e.value(
                "perch_validator_blocks_produced",
                &labels,
                bp.blocks_produced as f64,
            );
            e.value(
                "perch_validator_skip_percent",
                &labels,
                bp.skip_percent(),
            );
        }

        let votes: Vec<_> = r.snapshots.iter().filter_map(|s| s.vote_states.get(identity)).collect();
        if let Some(lamports) = votes.iter().map(|v| v.lamports).max() {
            e.value("perch_validator_vote_account_balance_sol", &labels, lamports_to_sol(lamports));
        }
        let income = crate::checks::income_for(r.snapshots, identity);
        if let Some(i) = income {
            e.value("perch_validator_vote_income_sol", &labels, lamports_to_sol(i));
        }
        if let (Some((rent, pos)), Some(vote)) = (alpenglow, votes.iter().max_by_key(|v| v.lamports)) {
            let req = crate::alpenglow::requirement(rent, &pos);
            let run = crate::alpenglow::runway(vote, &req, income);
            e.value("perch_validator_vote_net_sol_per_epoch", &labels, run.net_per_epoch as f64 / 1e9);
            if let Some(n) = run.boundaries {
                e.value("perch_validator_vote_runway_epochs", &labels, n as f64);
            }
        }
        use crate::alpenglow::Bls;
        if votes.iter().any(|v| v.bls == Bls::Registered) {
            e.value("perch_validator_bls_registered", &labels, 1.0);
        } else if votes.iter().any(|v| v.bls == Bls::Missing) {
            e.value("perch_validator_bls_registered", &labels, 0.0);
        }

        // Pool readings are cached per endpoint and differ only in age; any
        // one that answered is as good as another.
        if let Some(invoices) = r
            .snapshots
            .iter()
            .find_map(|s| s.vault_invoices.get(identity).and_then(|v| v.as_ref().ok()))
        {
            let a = crate::pools::arrears(invoices);
            e.value(
                "perch_validator_vault_unpaid_invoices",
                &labels,
                a.as_ref().map_or(0.0, |a| a.unpaid as f64),
            );
            e.value(
                "perch_validator_vault_owed_vsol",
                &labels,
                a.as_ref().map_or(0.0, |a| lamports_to_sol(a.owed)),
            );
        }
        if let Some(pos) = r
            .snapshots
            .iter()
            .filter_map(|s| s.jpool.get(identity).and_then(|v| v.as_ref().ok()))
            .max_by_key(|p| p.bonds.iter().map(|x| x.slot).max().unwrap_or(0))
        {
            for b in &pos.bonds {
                e.value(
                    "perch_validator_jpool_bond_sol",
                    &[("identity", identity.as_str()), ("validator", label), ("bond", b.name.as_str())],
                    lamports_to_sol(b.lamports),
                );
            }
            if !pos.is_empty() {
                e.value("perch_validator_jpool_stake_sol", &labels, lamports_to_sol(pos.pool_stake));
                e.value(
                    "perch_validator_jpool_security_requirement_sol",
                    &labels,
                    lamports_to_sol(pos.security_requirement(r.jpool_security_sol_per_1000)),
                );
            }
        }

    }

    // --- disks ---
    if !r.host_snapshots.is_empty() {
        e.metric(
            "perch_host_scrape_ok",
            "1 when node_exporter answered in the last cycle",
            "gauge",
        );
        for h in r.host_snapshots {
            e.value(
                "perch_host_scrape_ok",
                &[("host", &h.host)],
                h.is_usable() as u8 as f64,
            );
        }

        e.metric(
            "perch_filesystem_avail_bytes",
            "Space available to unprivileged processes",
            "gauge",
        );
        e.metric(
            "perch_filesystem_size_bytes",
            "Total filesystem size",
            "gauge",
        );
        e.metric(
            "perch_filesystem_used_percent",
            "Percentage of the filesystem in use",
            "gauge",
        );
        e.metric(
            "perch_filesystem_inodes_used_percent",
            "Percentage of inodes in use; a filesystem can exhaust these with space to spare",
            "gauge",
        );
        e.metric(
            "perch_filesystem_readonly",
            "1 when the filesystem has been remounted read-only",
            "gauge",
        );

        for h in r.host_snapshots {
            let mut mounts: Vec<_> = h.filesystems.values().collect();
            mounts.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
            for fs in mounts {
                let labels = [
                    ("host", h.host.as_str()),
                    ("mountpoint", fs.mountpoint.as_str()),
                    ("device", fs.device.as_str()),
                ];
                e.value(
                    "perch_filesystem_avail_bytes",
                    &labels,
                    fs.avail_bytes as f64,
                );
                e.value(
                    "perch_filesystem_size_bytes",
                    &labels,
                    fs.size_bytes as f64,
                );
                e.value(
                    "perch_filesystem_used_percent",
                    &labels,
                    fs.used_percent(),
                );
                e.value(
                    "perch_filesystem_inodes_used_percent",
                    &labels,
                    fs.inodes_used_percent(),
                );
                e.value(
                    "perch_filesystem_readonly",
                    &labels,
                    fs.readonly as u8 as f64,
                );
            }
        }
    }

    // --- Firedancer ---
    if !r.firedancer_snapshots.is_empty() {
        e.metric(
            "perch_firedancer_scrape_ok",
            "1 when the host's Firedancer metrics endpoint answered in the last cycle",
            "gauge",
        );
        for f in r.firedancer_snapshots {
            e.value(
                "perch_firedancer_scrape_ok",
                &[("host", &f.host)],
                f.metrics().is_some() as u8 as f64,
            );
        }

        e.metric(
            "perch_firedancer_state",
            "Firedancer's own diag_<subsystem>_state, as it numbers them. vote: 2 delinquent, 3 voting, \
             4 inadmissible. replay: 2 behind, 3 running. turbine: 2 stalled, 3 repair outpacing, 4 running. \
             0 is disabled and 1 not started in all three",
            "gauge",
        );
        e.metric(
            "perch_firedancer_caught_up",
            "1 once replay has reached the cluster tip since Firedancer started",
            "gauge",
        );
        e.metric(
            "perch_firedancer_boot_time_seconds",
            "Unix time Firedancer started; a change is a restart",
            "gauge",
        );
        e.metric(
            "perch_firedancer_accounts_used_percent",
            "Percentage of the accounts index in use; its capacity is fixed at startup",
            "gauge",
        );
        e.metric(
            "perch_firedancer_accounts_disk_used_bytes",
            "Bytes of the accounts database file holding live data",
            "gauge",
        );
        e.metric(
            "perch_firedancer_accounts_disk_allocated_bytes",
            "Allocated size of the accounts database file",
            "gauge",
        );
        for f in r.firedancer_snapshots {
            let Some(m) = f.metrics() else { continue };
            let host = [("host", f.host.as_str())];
            for (subsystem, state) in [
                ("vote", m.vote_state),
                ("replay", m.replay_state),
                ("turbine", m.turbine_state),
            ] {
                if let Some(v) = state {
                    e.value(
                        "perch_firedancer_state",
                        &[("host", f.host.as_str()), ("subsystem", subsystem)],
                        v as f64,
                    );
                }
            }
            if let Some(v) = m.caught_up {
                e.value("perch_firedancer_caught_up", &host, v as u8 as f64);
            }
            if let Some(v) = m.boot_time_unix {
                e.value("perch_firedancer_boot_time_seconds", &host, v as f64);
            }
            if let Some(v) = m.accounts_used_percent() {
                e.value("perch_firedancer_accounts_used_percent", &host, v);
            }
            if let Some(v) = m.accounts_disk_used_bytes {
                e.value("perch_firedancer_accounts_disk_used_bytes", &host, v as f64);
            }
            if let Some(v) = m.accounts_disk_allocated_bytes {
                e.value("perch_firedancer_accounts_disk_allocated_bytes", &host, v as f64);
            }
        }
    }

    if !r.peers.is_empty() {
        e.metric(
            "perch_peer_reachable",
            "1 when the peer's metrics endpoint answered",
            "gauge",
        );
        e.metric(
            "perch_peer_last_cycle_age_seconds",
            "How long ago the peer completed a cycle",
            "gauge",
        );
        e.metric(
            "perch_peer_visible",
            "1 when the peer could see the cluster in its last cycle",
            "gauge",
        );
        for p in r.peers {
            let labels = [("peer", p.name.as_str())];
            e.value(
                "perch_peer_reachable",
                &labels,
                p.reachable as u8 as f64,
            );
            if let Some(age) = p.last_cycle_age {
                e.value(
                    "perch_peer_last_cycle_age_seconds",
                    &labels,
                    age.as_secs_f64(),
                );
            }
            if let Some(v) = p.visible {
                e.value("perch_peer_visible", &labels, v as u8 as f64);
            }
        }
        // The header is written even with no window open: it is how `perch
        // maint` on a peer tells an instance that would confirm a window from
        // one too old to.
        e.metric(
            "perch_peer_maintenance_until_seconds",
            "Unix deadline of the maintenance window this instance has recorded for a peer. `perch maint` on that peer waits for this before reporting the machine safe to take down.",
            "gauge",
        );
        let mut windows: Vec<(&String, &u64)> = r.peer_maintenance.iter().collect();
        windows.sort();
        for (peer, until) in windows {
            e.value("perch_peer_maintenance_until_seconds", &[("peer", peer.as_str())], *until as f64);
        }
    }

    if !r.disk.projections().is_empty() {
        e.metric(
            "perch_filesystem_seconds_to_full",
            "Projected seconds until the filesystem fills, at the observed rate. Absent when not filling or when there is too little history to say.",
            "gauge",
        );
        e.metric(
            "perch_filesystem_fill_bytes_per_second",
            "Observed rate at which available space is being consumed",
            "gauge",
        );
        let mut keys: Vec<&String> = r.disk.projections().keys().collect();
        keys.sort();
        for key in keys {
            let Some((host, mountpoint)) = split_disk_key(key) else {
                continue;
            };
            let Some(Projection::Filling {
                time_to_full,
                bytes_per_sec,
            }) = r.disk.projections().get(key)
            else {
                // Deliberately emit nothing for NotFilling or Insufficient: a
                // sentinel like 0 or -1 would be graphed as a real value, and
                // "no data" is the honest rendering of "we cannot say".
                continue;
            };
            let labels = [("host", host), ("mountpoint", mountpoint)];
            e.value(
                "perch_filesystem_seconds_to_full",
                &labels,
                time_to_full.as_secs_f64(),
            );
            e.value(
                "perch_filesystem_fill_bytes_per_second",
                &labels,
                *bytes_per_sec,
            );
        }
    }

    e.out
}

#[cfg(test)]
static NO_GOSSIP: std::sync::LazyLock<HashMap<String, crate::sfdp::GossipNode>> =
    std::sync::LazyLock::new(HashMap::new);
#[cfg(test)]
static NO_WINDOWS: std::sync::LazyLock<HashMap<String, u64>> = std::sync::LazyLock::new(HashMap::new);
#[cfg(test)]
static NO_LABELS: std::sync::LazyLock<HashMap<String, String>> =
    std::sync::LazyLock::new(HashMap::new);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_values_are_escaped() {
        let mut e = Exposition::new();
        e.value("m", &[("check", "weird\"name\\here")], 1.0);
        assert!(e.out.contains(r#"check="weird\"name\\here""#), "got {}", e.out);
    }

    #[test]
    fn newlines_in_labels_cannot_break_the_exposition() {
        let mut e = Exposition::new();
        e.value("m", &[("check", "a\nb")], 1.0);
        assert_eq!(e.out.lines().count(), 1, "a label newline must not add a line");
    }

    #[test]
    fn unlabelled_metrics_render_bare() {
        let mut e = Exposition::new();
        e.value("perch_visible", &[], 1.0);
        assert_eq!(e.out.trim(), "perch_visible 1");
    }

    #[test]
    fn success_rate_of_an_unprobed_endpoint_is_zero_not_nan() {
        assert_eq!(EndpointHealth::default().success_rate(), 0.0);
    }

    #[test]
    fn success_rate_is_a_percentage_of_cycles() {
        let h = EndpointHealth {
            cycles: 8,
            usable: 6,
            transient_errors: 4,
            config_errors: 0,
        };
        assert_eq!(h.success_rate(), 75.0);
    }
}

#[cfg(test)]
mod notify_metrics {
    use super::*;
    use crate::notify::{ChannelCounts, NotifyCounts};

    fn empty_report(notify: NotifyCounts) -> String {
        let disk = DiskHistory::default();
        let states = HashMap::new();
        let health = HashMap::new();
        let suppressed = HashMap::new();
        render(&CycleReport {
            snapshots: &[],
            host_snapshots: &[], firedancer_snapshots: &[],
            peers: &[],
            peer_maintenance: &NO_WINDOWS,
            is_owner: true,
            disk: &disk,
            outcomes: &[],
            states: &states,
            endpoint_health: &health,
            suppressed: &suppressed,
            visible: true,
            silenced: false,
            cycle_duration: Duration::from_secs(1),
            unix_time: 1_700_000_000,
            maintenance_until: 0,
            restart_gossip_percent: None,
            start_time: 1_699_000_000,
            notify,
            maintenance_streak: 0,
            maintenance_awaiting_work: false,
            watchtower_name: "t",
            solana_cluster: "unpinned",
            validator_labels: &NO_LABELS,
            gossip: &NO_GOSSIP,
            alerting: crate::config::Alerting::Always,
            jpool_security_sol_per_1000: 0.5,
            credit_rates: &HashMap::new(),
        })
    }

    #[test]
    fn a_lost_page_is_visible_to_a_scrape() {
        let out = empty_report(NotifyCounts {
            pagerduty: ChannelCounts {
                failed: 3,
                ..Default::default()
            },
            telegram: ChannelCounts::default(),
        });
        assert!(
            out.contains(r#"perch_notify_failures_total{channel="pagerduty"} 3"#),
            "a dropped page must be scrapeable, got:\n{out}"
        );
        assert!(out.contains(r#"perch_notify_failures_total{channel="telegram"} 0"#));
    }

    /// A never-tested channel must report 0, not absent. An absent series makes
    /// a staleness alert silently fail to match instead of firing.
    #[test]
    fn an_untested_channel_still_exports_a_zero() {
        let out = empty_report(NotifyCounts::default());
        assert!(out.contains(r#"perch_notify_self_test_timestamp_seconds{channel="pagerduty"} 0"#));
        assert!(out.contains(r#"perch_notify_self_test_timestamp_seconds{channel="telegram"} 0"#));
    }
}

#[cfg(test)]
mod version_metric {
    use super::*;
    use crate::{notify::NotifyCounts, snapshot::NodeVersion};

    fn render_with(snaps: &[Snapshot]) -> String {
        render_announced(snaps, &NO_LABELS, &NO_GOSSIP)
    }

    fn render_announced(
        snaps: &[Snapshot],
        labels: &HashMap<String, String>,
        gossip: &HashMap<String, crate::sfdp::GossipNode>,
    ) -> String {
        render_rates(snaps, labels, gossip, &HashMap::new())
    }

    fn render_rates(
        snaps: &[Snapshot],
        labels: &HashMap<String, String>,
        gossip: &HashMap<String, crate::sfdp::GossipNode>,
        credit_rates: &HashMap<String, (Option<f64>, Option<f64>)>,
    ) -> String {
        let disk = DiskHistory::default();
        let (states, health, suppressed) = (HashMap::new(), HashMap::new(), HashMap::new());
        render(&CycleReport {
            snapshots: snaps,
            host_snapshots: &[], firedancer_snapshots: &[],
            peers: &[],
            peer_maintenance: &NO_WINDOWS,
            is_owner: true,
            disk: &disk,
            outcomes: &[],
            states: &states,
            endpoint_health: &health,
            suppressed: &suppressed,
            visible: true,
            silenced: false,
            cycle_duration: Duration::from_secs(1),
            unix_time: 1_700_000_000,
            maintenance_until: 0,
            restart_gossip_percent: None,
            start_time: 1_699_000_000,
            notify: NotifyCounts::default(),
            maintenance_streak: 0,
            maintenance_awaiting_work: false,
            watchtower_name: "t",
            solana_cluster: "unpinned",
            validator_labels: labels,
            gossip,
            alerting: crate::config::Alerting::Always,
            jpool_security_sol_per_1000: 0.5,
            credit_rates,
        })
    }

    fn snap(endpoint: &str, version: Option<NodeVersion>) -> Snapshot {
        let mut s = Snapshot::empty_for_test(endpoint);
        s.version = version;
        s
    }

    /// An endpoint that answered about the validator this cycle.
    fn observed(identity: &str) -> Snapshot {
        let mut s = Snapshot::empty_for_test("a");
        s.validators.insert(identity.into(), crate::snapshot::ValidatorObservation::Absent);
        s
    }

    /// The two numbers `vote_credit_rate` compares, so a dashboard can show
    /// the drop the alert is about.
    #[test]
    fn the_credit_rate_and_its_baseline_are_exported() {
        let labels = HashMap::from([("MindIdentity".to_string(), "mind-main".to_string())]);
        let rates = HashMap::from([("MindIdentity".to_string(), (Some(0.1072), Some(0.165)))]);
        let out = render_rates(&[observed("MindIdentity")], &labels, &NO_GOSSIP, &rates);
        assert!(
            out.contains(r#"perch_validator_credit_rate{identity="MindIdentity",validator="mind-main"} 0.1072"#),
            "got:\n{out}"
        );
        assert!(
            out.contains(r#"perch_validator_credit_rate_baseline{identity="MindIdentity",validator="mind-main"} 0.165"#),
            "got:\n{out}"
        );
    }

    /// Until there is enough history a value would be a guess, so there is none.
    #[test]
    fn a_credit_rate_not_yet_measured_is_not_exported() {
        let labels = HashMap::from([("MindIdentity".to_string(), "mind-main".to_string())]);
        let rates = HashMap::from([("MindIdentity".to_string(), (None, None))]);
        let out = render_rates(&[observed("MindIdentity")], &labels, &NO_GOSSIP, &rates);
        assert!(out.contains("# TYPE perch_validator_credit_rate gauge"), "got:\n{out}");
        assert!(!out.contains("perch_validator_credit_rate{"), "got:\n{out}");
        assert!(!out.contains("perch_validator_credit_rate_baseline{"), "got:\n{out}");
    }

    #[test]
    fn a_local_endpoint_version_is_exported_with_labels() {
        let out = render_with(&[snap(
            "localhost",
            Some(NodeVersion { solana_core: "4.3.0-rc.1".into(), feature_set: 3383571666 }),
        )]);
        assert!(
            out.contains(r#"perch_node_version{endpoint="localhost",version="4.3.0-rc.1",feature_set="3383571666"} 1"#),
            "got:\n{out}"
        );
    }

    fn fox_in_gossip() -> (HashMap<String, String>, HashMap<String, crate::sfdp::GossipNode>) {
        let node = crate::sfdp::GossipNode {
            version: "26.10.8".into(),
            client_id: Some("Firedancer".into()),
            feature_set: Some(2681577653),
        };
        (
            HashMap::from([("FoxIdentity".to_string(), "fox-main".to_string())]),
            HashMap::from([
                ("FoxIdentity".to_string(), node.clone()),
                // Left over from a validator since removed from the config.
                ("GoneIdentity".to_string(), node),
            ]),
        )
    }

    /// Firedancer with its RPC port off: no local endpoint, so the version the
    /// validator announces in gossip is what the dashboard shows.
    #[test]
    fn with_no_local_endpoint_the_gossip_version_is_exported() {
        let (labels, gossip) = fox_in_gossip();
        let out = render_announced(&[snap("publicnode", None)], &labels, &gossip);
        assert!(
            out.contains(r#"perch_node_version{endpoint="gossip",version="26.10.8",feature_set="2681577653",validator="fox-main"} 1"#),
            "got:\n{out}"
        );
        assert_eq!(out.matches("perch_node_version{").count(), 1, "got:\n{out}");
    }

    /// A box with its own node reports that node and nothing else, or a hub
    /// would show every watched validator's build as its own.
    #[test]
    fn a_local_endpoint_version_keeps_gossip_out() {
        let (labels, gossip) = fox_in_gossip();
        let local = snap("localhost", Some(NodeVersion { solana_core: "4.4.0".into(), feature_set: 1 }));
        let out = render_announced(&[local], &labels, &gossip);
        assert!(out.contains(r#"endpoint="localhost",version="4.4.0""#), "got:\n{out}");
        assert!(!out.contains(r#"endpoint="gossip""#), "got:\n{out}");
    }

    /// An endpoint that reported no version must emit no series at all, rather
    /// than a row claiming an empty version string.
    #[test]
    fn an_endpoint_without_a_version_emits_nothing() {
        let out = render_with(&[snap("publicnode", None)]);
        assert!(!out.contains("perch_node_version{"), "got:\n{out}");
    }
}

#[cfg(test)]
mod peer_windows {
    use super::*;
    use crate::notify::NotifyCounts;

    fn peer(name: &str) -> PeerStatus {
        PeerStatus {
            name: name.into(),
            priority: 2,
            validator: None,
            reachable: true,
            last_cycle_age: Some(Duration::from_secs(5)),
            visible: Some(true),
            version: None,
            uptime: None,
            maintenance_until: None,
            cluster: None,
            error: None,
        }
    }

    fn render_hub(peers: &[PeerStatus], windows: &HashMap<String, u64>) -> String {
        let disk = DiskHistory::default();
        let (states, health, suppressed) = (HashMap::new(), HashMap::new(), HashMap::new());
        render(&CycleReport {
            snapshots: &[], host_snapshots: &[], firedancer_snapshots: &[], peers, peer_maintenance: windows, is_owner: true, disk: &disk,
            outcomes: &[], states: &states, endpoint_health: &health, suppressed: &suppressed,
            visible: true, silenced: false, cycle_duration: Duration::from_secs(1),
            unix_time: 1_700_000_000, maintenance_until: 0, restart_gossip_percent: None, start_time: 1_699_000_000,
            notify: NotifyCounts::default(), maintenance_streak: 0, maintenance_awaiting_work: false,
            watchtower_name: "hub", solana_cluster: "unpinned", validator_labels: &HashMap::new(), gossip: &HashMap::new(), alerting: crate::config::Alerting::Peers,
            jpool_security_sol_per_1000: 0.5,
            credit_rates: &HashMap::new(),
        })
    }

    /// On 2026-11-23 refi-main was rebooted seconds after `perch maint
    /// restart`, before its window reached the hub, and the hub paged a dead
    /// machine. The hub now says which windows it holds, so `perch maint` can
    /// wait for that before the operator takes the box down.
    #[test]
    fn a_recorded_peer_window_is_exported() {
        let windows = HashMap::from([("refi-main".to_string(), 1_795_455_396u64)]);
        let out = render_hub(&[peer("refi-main"), peer("fox-main")], &windows);
        assert!(
            out.contains("perch_peer_maintenance_until_seconds{peer=\"refi-main\"} 1795455396\n"),
            "got:\n{out}"
        );
        assert!(!out.contains("perch_peer_maintenance_until_seconds{peer=\"fox-main\"}"), "got:\n{out}");
    }

    /// With no window open the metric is still declared: its absence is how
    /// `perch maint` recognises a peer too old to confirm anything.
    #[test]
    fn the_metric_is_declared_with_no_window_open() {
        let out = render_hub(&[peer("refi-main")], &HashMap::new());
        assert!(out.contains("# TYPE perch_peer_maintenance_until_seconds gauge"), "got:\n{out}");
        assert!(!out.contains("perch_peer_maintenance_until_seconds{"), "got:\n{out}");
    }

    #[test]
    fn an_instance_with_no_peers_declares_nothing_about_them() {
        let out = render_hub(&[], &HashMap::new());
        assert!(!out.contains("perch_peer_maintenance_until_seconds"), "got:\n{out}");
    }
}

#[cfg(test)]
mod build_identity {
    use super::*;
    use crate::notify::NotifyCounts;

    /// Eight binaries shipped in one day all labelled 0.1.0. The commit is the
    /// label that actually distinguishes builds, so it must be exported.
    #[test]
    fn build_info_carries_version_and_commit() {
        let disk = DiskHistory::default();
        let (states, health, suppressed) = (HashMap::new(), HashMap::new(), HashMap::new());
        let out = render(&CycleReport {
            snapshots: &[], host_snapshots: &[], firedancer_snapshots: &[], peers: &[], peer_maintenance: &NO_WINDOWS, is_owner: true, disk: &disk,
            outcomes: &[], states: &states, endpoint_health: &health, suppressed: &suppressed,
            visible: true, silenced: false, cycle_duration: Duration::from_secs(1),
            unix_time: 1_700_000_000, maintenance_until: 0, restart_gossip_percent: None, start_time: 1_699_000_000,
            notify: NotifyCounts::default(), maintenance_streak: 0, maintenance_awaiting_work: false,
            watchtower_name: "t", solana_cluster: "unpinned", validator_labels: &HashMap::new(), gossip: &HashMap::new(), alerting: crate::config::Alerting::Always,
            jpool_security_sol_per_1000: 0.5,
            credit_rates: &HashMap::new(),
        });
        let expected = format!(
            r#"perch_build_info{{version="{}",commit="{}"}} 1"#,
            env!("CARGO_PKG_VERSION"),
            crate::COMMIT
        );
        assert!(out.contains(&expected), "got:\n{out}");
        // COMMIT is a compile-time constant, so asserting it is non-empty is
        // vacuous; what matters is that the rendered line carries it.
        assert!(crate::BUILD.starts_with(concat!(env!("CARGO_PKG_VERSION"), " (")), "{}", crate::BUILD);
    }
}

#[cfg(test)]
mod alpenglow_metrics {
    use super::*;
    use crate::{
        alpenglow::{Bls, VoteAccountState},
        notify::NotifyCounts,
        snapshot::{EpochInfo, ValidatorObservation, VoteAccountInfo},
    };

    fn render_with(snaps: &[Snapshot], labels: &HashMap<String, String>) -> String {
        let disk = DiskHistory::default();
        let (states, health, suppressed) = (HashMap::new(), HashMap::new(), HashMap::new());
        render(&CycleReport {
            snapshots: snaps,
            host_snapshots: &[], firedancer_snapshots: &[],
            peers: &[],
            peer_maintenance: &NO_WINDOWS,
            is_owner: true,
            disk: &disk,
            outcomes: &[],
            states: &states,
            endpoint_health: &health,
            suppressed: &suppressed,
            visible: true,
            silenced: false,
            cycle_duration: Duration::from_secs(1),
            unix_time: 1_700_000_000,
            maintenance_until: 0,
            restart_gossip_percent: None,
            start_time: 1_699_000_000,
            notify: NotifyCounts::default(),
            maintenance_streak: 0,
            maintenance_awaiting_work: false,
            watchtower_name: "t",
            solana_cluster: "testnet",
            validator_labels: labels,
            gossip: &NO_GOSSIP,
            alerting: crate::config::Alerting::Always,
            jpool_security_sol_per_1000: 0.5,
            credit_rates: &HashMap::new(),
        })
    }

    fn snap(bls: Bls) -> Snapshot {
        let mut s = Snapshot::empty_for_test("a");
        s.epoch_info = Some(EpochInfo { absolute_slot: 4_320_100, epoch: 10, slot_index: 100, slots_in_epoch: 432_000 });
        s.validators.insert(
            "ID".into(),
            ValidatorObservation::Voting(VoteAccountInfo {
                vote_pubkey: "VOTE".into(),
                node_pubkey: "ID".into(),
                activated_stake: 1,
                commission: 5,
                last_vote: 4_320_090,
                epoch_credits: vec![(10, 5, 0)],
            }),
        );
        s.vote_rent_lamports = Some(19_761_200);
        s.vote_states.insert(
            "ID".into(),
            VoteAccountState { lamports: 6_481_200_000, bls, inflation_commission_bps: None, block_revenue_commission_bps: None },
        );
        s.vote_income.insert("ID".into(), 637_000_000);
        s
    }

    #[test]
    fn admission_inputs_are_exported() {
        let labels = HashMap::from([("ID".to_string(), "chimps-1".to_string())]);
        let out = render_with(&[snap(Bls::Registered)], &labels);
        for line in [
            "perch_vat_per_epoch_sol 0.8",
            "perch_vote_account_minimum_sol 0.8197612",
            r#"perch_validator_vote_account_balance_sol{identity="ID",validator="chimps-1"} 6.4812"#,
            r#"perch_validator_bls_registered{identity="ID",validator="chimps-1"} 1"#,
            r#"perch_validator_vote_income_sol{identity="ID",validator="chimps-1"} 0.637"#,
            // 0.637 earned against the 0.8 SOL VAT.
            r#"perch_validator_vote_net_sol_per_epoch{identity="ID",validator="chimps-1"} -0.163"#,
            // (6.4812 - 0.8198) / 0.163 = 34.7, plus the boundary passed now.
            r#"perch_validator_vote_runway_epochs{identity="ID",validator="chimps-1"} 35"#,
        ] {
            assert!(out.contains(line), "missing {line:?} in:\n{out}");
        }
    }

    /// A vote account that earns more than the VAT has no runway to report:
    /// "absent" is the honest rendering of "not draining", where a number
    /// would have to pretend to be infinity.
    #[test]
    fn a_vote_account_that_is_not_draining_exports_no_runway() {
        let mut s = snap(Bls::Registered);
        s.vote_income.insert("ID".into(), 2_000_000_000);
        let out = render_with(&[s], &HashMap::new());
        assert!(out.contains(r#"perch_validator_vote_net_sol_per_epoch{identity="ID",validator="ID"} 1.2"#), "got:\n{out}");
        assert!(!out.contains("perch_validator_vote_runway_epochs{"), "got:\n{out}");
    }

    /// No endpoint reporting the field must not read as "no key".
    #[test]
    fn an_unreported_bls_key_emits_no_series() {
        let out = render_with(&[snap(Bls::NotReported)], &HashMap::new());
        assert!(!out.contains("perch_validator_bls_registered{"), "got:\n{out}");
        let out = render_with(&[snap(Bls::Missing)], &HashMap::new());
        assert!(out.contains(r#"perch_validator_bls_registered{identity="ID",validator="ID"} 0"#), "got:\n{out}");
    }
    #[test]
    fn pool_obligations_are_exported() {
        use crate::pools::{Asset, Bond, Invoice, JpoolPosition};
        let mut s = snap(Bls::Registered);
        let inv = |epoch, outstanding| Invoice { vault: "V".into(), epoch, amount: 27_000_000, outstanding };
        s.vault_invoices.insert("ID".into(), Ok(vec![inv(1048, 0), inv(1049, 27_000_000), inv(1050, 27_000_000)]));
        s.jpool.insert(
            "ID".into(),
            Ok(JpoolPosition {
                bonds: vec![Bond { address: "B".into(), name: "performance".into(), asset: Asset::Sol, lamports: 504_393_361, slot: 1 }],
                pool_stake: 28_416_459_181,
            }),
        );
        let labels = HashMap::from([("ID".to_string(), "chimps-1".to_string())]);
        let out = render_with(&[s], &labels);
        for line in [
            r#"perch_validator_vault_unpaid_invoices{identity="ID",validator="chimps-1"} 2"#,
            r#"perch_validator_vault_owed_vsol{identity="ID",validator="chimps-1"} 0.054"#,
            r#"perch_validator_jpool_bond_sol{identity="ID",validator="chimps-1",bond="performance"} 0.504393361"#,
            r#"perch_validator_jpool_stake_sol{identity="ID",validator="chimps-1"} 28.416459181"#,
            r#"perch_validator_jpool_security_requirement_sol{identity="ID",validator="chimps-1"} 0.014208229"#,
        ] {
            assert!(out.contains(line), "missing {line:?} in:\n{out}");
        }
    }

    /// Never asked, or the endpoint failed: absent, not a reassuring zero.
    #[test]
    fn unread_pool_obligations_emit_no_series() {
        let mut s = snap(Bls::Registered);
        s.vault_invoices.insert("ID".into(), Err("transient: 429".into()));
        let out = render_with(&[s], &HashMap::new());
        assert!(!out.contains("perch_validator_vault_unpaid_invoices{"), "got:\n{out}");
        assert!(!out.contains("perch_validator_jpool_bond_sol{"), "got:\n{out}");
        assert!(!out.contains("perch_validator_jpool_stake_sol{"), "got:\n{out}");
    }
}
