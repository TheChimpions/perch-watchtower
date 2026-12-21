# How perch decides what to alert on

The reasoning behind perch's behaviour. For setting it up, see the [quickstart](../README.md#quickstart); for running it, [operations](operations.md).

## Why

A watchtower's job is to wake you when the validator needs you, and only then. The most common way watchtowers fail at it is by confusing *I could not find out* with *something is wrong*.

agave-watchtower treats an endpoint that fails to answer as a failure. With three endpoints a majority must agree, so one flaky provider is outvoted, but once a majority cannot be reached it pages "Watchtower is unreliable", through the same channels and at the same PagerDuty severity as a delinquent validator. With one endpoint, any timeout does it. Two minutes of ordinary public-endpoint flakiness is enough. The only mitigation it offers is `--ignore-http-bad-gateway`, which covers HTTP 502 and nothing else.

perch makes that class of page impossible rather than merely configurable. The [comparison](comparison.md) goes through both tools feature by feature, with links to agave-watchtower's source.

## The design rule

Evidence about the **validator** and evidence about the **observability path** are different types, and only the first can page you.

```rust
pub enum Verdict {
    Healthy,            // the endpoint answered, and things are fine
    Unhealthy(String),  // the endpoint answered, and things are broken
    Unknown(String),    // we do not know
}
```

Every transport outcome — timeout, 429, any 5xx, connection reset, unparseable body, HTML error page from a CDN — becomes `Unknown`. There is no code path that converts `Unknown` into `Unhealthy`. An RPC failure cannot alert you because the type does not permit it, not because a flag is set.

Everything else follows from that: corroboration across endpoints, hold-downs that only count time spent actually looking, one page per event, and state that survives a restart. The sections below explain each; the [comparison](comparison.md) shows what they change in practice.

### Corroboration

Each cycle every endpoint is probed independently and produces its own verdict per check. A check may only fire when at least `min_confirmations` endpoints independently agree *and* no larger group disagrees. A single provider serving a stale vote-account list cannot page you.

### Stale endpoints are discarded, not trusted

An endpoint that is frozen or far behind still *answers*. It reports an old `lastVote` against its own old slot, computes a small lag, and votes Healthy — outvoting endpoints that can see the real problem. Any endpoint more than `max_endpoint_lag_slots` (default 300, ~2 minutes) behind the most advanced endpoint in the cycle has everything it said discarded. This is what makes it safe to mix endpoints of different quality.

### Hold-downs measured in observed time

`pending_for` accumulates only across cycles that produced a definite answer, and each observation credits at most one interval. This is the difference that matters after an outage: a wall-clock threshold would already be satisfied when visibility returns, and the first bad reading would page immediately.

### One event, one page

A delinquent validator is necessarily also a validator whose last vote is stale and whose credits have stopped. Without inhibition, an early perch build opened a PagerDuty incident for each of those symptoms of that single event. Prometheus solves this with `inhibit_rules`; perch does the same, keyed per validator:

```
cluster_stalled       inhibits  every validator vote/lag check, node_behind
vote_account_missing  inhibits  vote_delinquent, vote_lag, vote_stalled, vote_credit_rate, its own node_behind
vote_delinquent       inhibits  vote_lag, vote_stalled, vote_credit_rate, its own node_behind
vote_lag              inhibits  vote_credit_rate
```

"Its own node_behind" is the validator's local RPC: the endpoint whose node answers as that validator's identity, or, when it cannot answer, a loopback endpoint on the host that declares the validator. On 2026-10-23 chimpions-mainnet's local RPC was down for its whole restart and paged next to the delinquency it was part of.

The surviving alert lists the suppressed symptoms in its body, so you lose nothing. A cause counts while its verdict is *confirmed* unhealthy, never while merely inconclusive, and also while it is still firing: a delinquency clears over `clear_after` cycles, and the lag it caused stays folded until it has. Inhibition never crosses validators.

A symptom that fired while held back pages only if it is still unhealthy once its cause is gone. Before 1.4.0 it was announced the cycle its cause cleared, healthy or not: chimpions-mainnet's vote lag and credit checks paged with "no detail" at both recoveries on 2026-10-23. Unrelated checks are never inhibited — a commission change, which may mean a compromised identity, is never masked by delinquency.

### Restarts do not orphan incidents

Alert state is persisted every cycle. Without it, restarting during an incident loses the PagerDuty dedup key: the eventual resolve goes out under a fresh UUID PagerDuty has never seen, and the real incident stays open forever. A restart also does not re-announce firing checks, does not shorten any hold-down, and a corrupt or version-mismatched state file starts clean rather than refusing to boot.

### A watchtower that can die silently is not finished

If perch panics, is OOM-killed, or its host dies, you get silence — which looks exactly like everything being fine. It checks in with an external service (Healthchecks.io, Better Stack, Cronitor, Dead Man's Snitch, PagerDuty heartbeat) on every cycle, and by default only when it could actually see the cluster, so the switch reports "working" rather than merely "running".

### An alert nobody receives is not an alert

Every check answers "is the validator healthy". None of them answer the question that decides whether any of it matters: *if it were broken, could anyone be told?*

A revoked routing key, a rotated bot token or a new egress rule leaves every check reporting healthy while nothing can leave the box. Perch would show zero alerts firing and page nobody, and you would find out during the outage.

So perch counts its own deliveries, and on a schedule it sends a real message down the real path: a PagerDuty change event and a Telegram ℹ️. That proves the routing key and the egress without opening an incident or waking anyone. See [verifying alerting](operations.md#verify-your-alerting-before-trusting-it).

### Disks

A full disk is one of the most common ways a validator dies, and RPC exposes nothing about the filesystem. perch scrapes node_exporter on each validator over the private network.

**A percentage threshold is the wrong primary signal.** 85% of a 4TB disk is 600GB of headroom; 85% of a 500GB disk is 75GB. Since the ledger and accounts database grow continuously, what matters is how long you have. So the paging signal is **projected time-to-full**, with a free-space floor as the backstop:

```
chimps-1-box /mnt/ledger is filling up
/mnt/ledger has 96.4 GB free and is filling at 18.2 GB/hour; projected full in 5h 18m
```

Free space on a validator is a sawtooth — snapshots accumulate, then get purged — so the slope is fitted by least squares over a multi-hour window rather than taken from the last two samples, which would alternate between "full in minutes" and "never". Below `min_history` the check reports **unknown**, not healthy: "we have not been watching long enough" is not "fine", and unknown never pages.

**A one-off drop is not a fill rate.** On 2026-10-23 a validator unpacked its accounts database onto chimpions-mainnet's root filesystem in six minutes, and free space then sat flat. Fitted through, that one drop read as 115 GB an hour for the next six hours. A drop between two samples of more than 10 GB and ten times the window's typical change is a step: the fit uses only what came after it, and reports unknown until there is `min_history` of that. Rises are never steps, so the snapshot sawtooth is fitted exactly as before.

**A disk that is not mounted pages.** Each mountpoint a host lists in `mountpoints` must be reported by node_exporter. One that is not, for two minutes, is `disk_missing`: whatever writes there is filling the filesystem underneath. That was the cause on 2026-10-23, and it is the page that names it.

**The free-space floor scales with the device.** An absolute floor is right for a multi-terabyte ledger disk and absurd for a 1 GB `/boot`, which can never have 40 GB free and would alert forever. The effective floor is whichever is smaller: the configured absolute value, or `max_floor_percent` (default 25%) of the filesystem.

| filesystem | configured | effective |
|---|---|---|
| 4 TB ledger | 40 GB | **40 GB** — absolute governs |
| 988 MB `/boot` | 40 GB | **0.24 GB** — the cap governs |

Also checked: a filesystem remounted **read-only** (how a disk usually fails under a validator — immediate page, no hold-down), and **inode exhaustion**, which can happen with space to spare.

### Kernel advisories are listed, not discovered

A few times a year a kernel bug needs every operator to act the same day, and the hard part is not hearing about it but knowing a week later which box never got the stopgap and which has had the fix sitting unbooted. perch tracks each host through that from the one thing it can read without privilege, the running kernel version.

Which bugs is a curated list, compiled into the binary and extended from the config, rather than a CVE feed. Ubuntu's tracker lists over three thousand high-priority kernel CVEs for 24.04 and rated NoisyTCP "medium": a feed would be ignored within a week and would have missed the one that mattered. And perch only claims what it can see. A stopgap is a sysctl or a firewall rule, and seeing either would mean loosening the sandbox or running something as root, which is the wrong trade for a process that sits next to a validator. So the operator applies the stopgap and declares it, with `mitigated` on the host, and perch tracks the rest: the box is "exposed" until it is declared or patched, and the declaration is flagged once a fixed kernel makes it stale. Details in [deployment.md](deployment.md#kernel-advisories).

### One page, even across layers

Link a host to the validator it runs:

```toml
[[hosts]]
name = "chimps-1-box"
url = "http://10.0.0.5:9100/metrics"
validator = "chimps-1"
```

Now a full, read-only or unmounted ledger disk explains the delinquency it causes. Measured against the real binary, a read-only `/mnt/ledger` on a delinquent validator produces exactly one page:

```
chimps-1-box /mnt/ledger is read-only
/mnt/ledger (/dev/nvme1n1) has been remounted read-only, which is how a failing
disk usually presents
Also observed: chimps-1 delinquent, last vote slot 312869910; chimps-1 last vote
is 5150 slots behind the cluster; ...
```

Six checks suppressed, one page, naming the cause rather than the symptom. Without the link, disk problems inhibit nothing — there is nothing to say whose disk it is, so suppressing a delinquency would be a guess.

### Firedancer says what state it is in

Firedancer is usually run with its RPC port off, so there is no local node to compare against the cluster, and a validator that falls behind is first noticed when the cluster calls it delinquent. But its metric tile serves a page in which it reports its own verdict on voting, replay and turbine (`diag_vote_state` and friends), a heartbeat for every tile, and how full its accounts index is. perch reads that page for any host that sets `firedancer_url`. It is a plain HTTP GET, so it fits the rule that perch holds no keys and needs no privilege.

It is one source, so nothing corroborates it, and the tri-state rule does the work instead:

- **Silence is only evidence where the machine is known to be up.** A port that does not answer pages as `firedancer_down` when perch is on that machine, or when the machine's node_exporter answered in the same cycle. From anywhere else it is Unknown: the path could be what broke.
- **A start-up is not an incident.** Until replay first reaches the tip (`replay_is_caught_up`), "behind" and "delinquent" are held as warming up. They neither fire nor count toward "this check cannot be evaluated".
- **An absent metric is no opinion.** The names are Firedancer's, and they differ between versions and forks. A metric the build does not export produces no check; a state value perch does not know reads Unknown.
- **A stalled tile is measured against the page, not perch's clock.** A tile marked running is stalled when its heartbeat trails the freshest tile's by more than `stale_after`. The two machines need not agree on the time, and the tiles that exit after boot (the snapshot loaders) are not running, so their old heartbeats mean nothing.

The accounts index is the one capacity here that a disk check cannot see: it is sized when Firedancer starts, so it fills up inside a file with plenty of room left. The limit is `max_accounts` under `[accounts]` in Firedancer's config, and Firedancer crashes if the chain outgrows it. It gets two bands like inodes, but higher, at 97% and 99%: mainnet already filled 95% of Firedancer's default of 1.3 billion in November 2026 and grew about 0.06% a day, so lower bands would warn on every stock install while the limit was still months away. For the same reason the reminder is daily, not every 30 minutes.

With `validator` set on the host, whatever Firedancer reports explains the delinquency it causes, widest cause first: turbine stalled explains replay behind, which explains not voting, which explains the cluster's view.

### Validator health is strict; RPC trouble is patient

Delinquency fires in 60 seconds. Everything describing the *monitoring path* — blindness, `node_behind`, `peer_down` — waits ten minutes or more. A test asserts every RPC-side threshold stays at least 5× more patient than delinquency, so that asymmetry cannot erode by accident.

Delinquency can afford to be strict because it already requires `min_confirmations` independent endpoints to agree. The hold-down is not carrying the false-positive load, so making it long bought almost no accuracy and cost minutes of a real outage — which is lost block rewards.

### The vote account is the balance that matters

Before Alpenglow the identity paid for every vote transaction, about 2 SOL per epoch, and an empty one took the validator delinquent. perch watched it in two bands until 1.3.0.

Under Alpenglow votes are not transactions, so the identity pays for nothing that keeps a validator voting. On five testnet validators the identity fell about 1.9 SOL a day until the switch, and has risen slowly since, on block fees alone. perch no longer fetches or checks the identity balance. A state an older version saved for `identity_balance` is retired on upgrade like any other removed check, so an incident it opened is resolved rather than left open.

The vote account takes over (SIMD-0357). At the first slot of every epoch N+1 the runtime decides which vote accounts take part in epoch N+2, and admits only those that

1. have a BLS public key registered,
2. hold at least the rent-exempt minimum plus one epoch's Validator Admission Ticket (VAT), and
3. rank among the 2,000 most-staked accounts that pass 1 and 2.

Admitted accounts then have the VAT burned. The check runs before rewards are calculated, so commission paid at that boundary does not count toward it. An account that fails cannot vote or produce blocks for an epoch, and earns no rewards for it.

`vote_admission` evaluates 1 and 2 against the next boundary, from public RPC: the vote account and the rent minimum. It pages when the next boundary would exclude the validator, and sends a Telegram warning when the balance covers fewer than three more boundaries with no income:

```
chimps-1 will fail the VAT check at the start of epoch 1050, in about 17h: its
vote account holds 0.0198 SOL and needs 0.8198 SOL (rent-exempt 0.0198 plus one
epoch's VAT 0.80): 0.8000 SOL short. It will be unable to vote or produce
blocks in epoch 1051.
```

Three details decide whether that is right:

- **No feature account is read.** 1.3.0 ships after Alpenglow and every slot-time reduction are active on every cluster perch watches. 200ms slots took effect on mainnet in epoch 1053, so the VAT is a constant 0.8 SOL. It was 1.6 SOL at 400ms and fell with each reduction. Pointed at a cluster without Alpenglow or still on longer slots, `vote_admission` would be wrong, so disable it there.
- **"Not reported" is not "missing".** An RPC node too old to report BLS keys reads as unknown, never as a validator without one.

The 2,000-account cap is not evaluated. It needs every other vote account's key and balance, and both clusters are far below it: mainnet has under 700 staked vote accounts.

### Nodes you operate, versus data sources

Mark your own RPC so it is *checked*, not merely used:

```toml
[[endpoints]]
name    = "localhost"
url     = "http://127.0.0.1:8899"
monitor = true
```

A validator's own RPC answering but lagging is invisible to every other check — `find_stale` quietly discards it, and on a non-voting failover spare there is no vote account to go delinquent. Without this, a spare that crashed or fell hours behind looks exactly like a healthy one.

### Blindness is its own alert

Suppressing noise must not become silently ignoring an outage. If fewer than `min_definite` endpoints answer, all checks freeze — and that state is itself reported: Telegram at 5 minutes, PagerDuty at 20. Long enough that ordinary provider flakiness never reaches it.

The one exception is a `cluster-restart` window. A halted cluster takes its public RPC providers down with it, so blindness there is the expected state, not a fault in the monitoring path: it is not counted, and the clock starts from zero if the window ends while still blind.

Likewise, if the cluster is visible but one check stays inconclusive past the blindness page threshold, that check is reported once as starved — a frozen check nobody knows about is worse than a noisy one.

### Delegation program compliance

The Solana Foundation Delegation Program publishes a minimum validator version per upcoming epoch. Fall below it and the foundation's stake leaves. Perch polls that schedule and compares it to the version the validator announces in gossip, in two non-overlapping bands:

- **`sfdp_version_warn`** — you meet today's floor, but the *next* epoch raises it above your version. Telegram, roughly an epoch to act.
- **`sfdp_version_critical`** — you are below the floor for the epoch that has **already started**. Stake is at risk now, so this pages.

```
chimpions-mainnet runs agave 4.2.2; the delegation program requires >= 4.3.0
from epoch 1042, the next one. Upgrade before it starts to keep foundation stake.
```

The version and the client come from `getClusterNodes`, the gossip listing any endpoint can relay. That is the version the foundation itself sees, and it means the check needs nothing from the validator's own RPC port: a Firedancer node run with RPC off is covered, and so is a validator a box only watches from outside. The listing is fetched from one endpoint at `poll_interval`, not every cycle. A local endpoint's `getVersion` is the fallback when gossip has no entry.

The schedule has a floor per client, and the numbers are not comparable: Agave is at 4.x, Firedancer at 26.x. Each validator is held to its own client's column. Forks count as their base client (Jito, BAM, Harmonic and Rakurai as Agave or Firedancer, whichever they are built on). Where the schedule says a client is not allowed at all, as it does for Frankendancer on mainnet, running it reads as below the floor.

Only the very next epoch warns. A floor three epochs out is real but not yet actionable, and warning for days is how a useful alert becomes wallpaper.

```toml
[checks.sfdp_version]
enabled = true
severity = "page"          # the critical band; warn is always notify
poll_interval = "1h"       # floored at 5m
announce_changes = false   # true on one box per cluster
```

Version comparison is real semver, so `4.3.0-rc.0 < 4.3.0-rc.1 < 4.3.0` — a release candidate does **not** satisfy a floor of the release, which is exactly what a hand-rolled string comparison gets wrong. The check reads Unknown, never unhealthy, when the foundation API is unreachable, the cluster is not covered, or the local node's identity cannot be determined.

### Stake pool obligations

Some stake comes with conditions that lapse while the validator itself looks perfectly healthy. Perch reads two of them straight from the pools' programs:

- **The Vault** bills each validator in vSOL, one `Invoice` account per epoch (program `EpoivtVh9dgWFxE6MYgF3YnobYWtZr2VfCuP7iT3N927`). Paying one zeroes its outstanding amount; ten unpaid and the Vault removes the validator. `vault_invoices_warn` notifies at 6 unpaid, `vault_invoices_critical` pages at 9, counted in the vault where the validator is furthest behind.
- **JPool** holds a bond against each validator (program `BondQ7KqZreTcW2UbeTNDcLCJQ3aXAtLn2Fm6ftaJDU`): the legacy SOL bond, the JSOL bond, or both, summed in SOL with JSOL at the pool's exchange rate. JPool claims from it each epoch the validator falls short of its target APY. Only a validator set up on JPool is judged: one with a bond account and stake from the pool. Either missing reads healthy. `jpool_bond_critical` pages when the bond is below the security requirement, 0.5 SOL per 1,000 SOL of JPool stake. `jpool_bond_warn` notifies below JPool's documented 1 SOL minimum, or when the headroom over the security requirement will run out within a week. That runway is fitted from a week of hourly readings, so it counts both claims and the requirement rising with pool stake. Until two days of readings exist, it falls back to warning when the bond covers the requirement by less than 1.5x. With `announce_drawdowns = true`, each drawdown also gets a Telegram note with the amount.

```
chimpions has 9 unpaid Vault invoices (epochs 1042-1050, 0.2430 vSOL owed to
vault Fn5F...); the Vault removes a validator at 10, 1 more invoice (1 epoch)
away.
```

Neither needs configuring. Invoices are found from the vote account the cluster reports for the identity, and bonds from the identity itself, so a validator that joins either pool is covered from the next cycle, and one in neither has nothing owed and reads healthy.

JPool's bond *health* is the bond over a requirement with two parts: security, 0.5 SOL per 1,000 SOL of the validator's JPool stake, and the APY shortfall, which JPool computes off-chain. The stake is on-chain: the pool's validator list holds what it delegates to each vote account, and direct stake goes through the pool, so it is included. Perch therefore computes the security part exactly and treats it as a floor. The full requirement is never lower, so a bond below it is certainly under 100% health, with no false positive possible from the part perch cannot see. The cost is the other direction: a bond above the security requirement can still be under 100% if the shortfall part is large, which the runway warning is there to catch early. Per-claim drawdown notes are available with `announce_drawdowns = true`, off by default.

```
chimpions JPool bond is 0.8000 SOL, below the 1.0000 SOL security requirement
(0.5 SOL per 1,000 SOL of the 2000.00 SOL JPool delegates to it), so bond
health is at most 80%. JPool starts a grace period below 100%, halves the
delegation below 80% and suspends it below 50%.
```

These are program scans (`getProgramAccounts`), so they are never sent to a local node: without an account index, a validator would walk its whole accounts database to answer. They are cached per endpoint for `poll_interval` (10m), run only on mainnet or an unpinned cluster, and confirmed by `min(min_confirmations, non-local endpoints)` endpoints. A config with only a local endpoint has no pool checks at all rather than checks that can only ever starve.

## What is actually hard about this

The plumbing — tri-state verdicts, corroboration, hold-downs, inhibition — is the easy part, and it was right early. Every false positive in production came from choosing the wrong thing to measure:

- A free-space floor with no relationship to device size, so a 1 GB `/boot` was permanently critical.
- Monitoring the vote account balance, which tracks treasury operations rather than health.
- A delinquency hold-down tuned as though corroboration did not already exist, so a real outage was reported minutes late.

In each case the machinery worked perfectly and reported exactly what it was told to care about. If you adapt this, expect your thresholds to be wrong before your logic is, and expect the corrections to come from operators rather than tests.
