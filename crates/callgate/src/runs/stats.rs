//! `callgate runs stats` (APP-009): what the journal says about approvals,
//! in numbers. It reads `journal_entries` alone, a page at a time, and keeps
//! counters, never an entry: what it holds grows with the tools, rules,
//! approvers and grants it meets, and not with the runs. Of what an entry
//! says, only tool names and rule ids are in the result (criterion 4 of
//! #698). It reads no clock.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use callgate_journal::{CheckedEntries, Entry, EntryKind};
use serde_json::{Value, json};

use super::{Reader, RunsError};

/// How many runs, or approval records, one read of the store takes: `serve`
/// can restart its WAL between two.
const PAGE: u32 = 1_000;

/// An approval that took less than this is one of the signs of fatigue.
const QUICK_MS: u64 = 2_000;

/// How many runs that do not verify [`Stats::broken_runs`] names.
pub const BROKEN_NAMED: usize = 10;

/// The runs a report is about: those that started at or after `since_ms`
/// and before `until_ms`. A run whose start cannot be read is in every
/// window, since nothing says it is not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Window {
    /// Runs that started at this time or later.
    pub since_ms: Option<u64>,
    /// Runs that started before this time.
    pub until_ms: Option<u64>,
}

impl Window {
    fn holds(self, started: Option<&Value>) -> bool {
        let Some(at) = started.and_then(|start| start["at_ms"].as_u64()) else {
            return true;
        };
        self.since_ms.is_none_or(|since| at >= since)
            && self.until_ms.is_none_or(|until| at < until)
    }

    fn is_open(self) -> bool {
        self.since_ms.is_none() && self.until_ms.is_none()
    }
}

/// Values counted in a table of fixed size, for their median and
/// percentiles: each below 1,024 has a cell of its own, and each power of
/// two above has 512, so a value read back from the middle of its cell is
/// within 0.1% of what went in. The count, the sum and the largest are
/// exact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spread {
    cells: Vec<u64>,
    /// How many values.
    pub count: u64,
    /// Their sum.
    pub total: u128,
    largest: u64,
}

impl Spread {
    const EXACT: u64 = 1_024;
    const PER_POWER: u64 = 512;

    fn add(&mut self, value: u64) {
        let cell = usize::try_from(Self::cell(value)).unwrap_or(usize::MAX);
        if self.cells.len() <= cell {
            self.cells.resize(cell + 1, 0);
        }
        self.cells[cell] += 1;
        self.count += 1;
        self.total += u128::from(value);
        self.largest = self.largest.max(value);
    }

    /// How far a value of a cell past the exact ones is shifted: what is
    /// left is from 512 to 1,023.
    fn cell(value: u64) -> u64 {
        if value < Self::EXACT {
            return value;
        }
        let shift = u64::from(value.ilog2()) - 9;
        Self::EXACT + (shift - 1) * Self::PER_POWER + (value >> shift) - Self::PER_POWER
    }

    /// The middle of `cell`.
    fn value(cell: u64) -> u64 {
        let Some(past) = cell.checked_sub(Self::EXACT) else {
            return cell;
        };
        let shift = past / Self::PER_POWER + 1;
        ((past % Self::PER_POWER + Self::PER_POWER) << shift) + (1 << (shift - 1))
    }

    /// The smallest value that `percent` of the values are no larger than:
    /// for the median of an even count, the lower of the middle two. `None`
    /// over nothing.
    pub fn percentile(&self, percent: u64) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let rank = (u128::from(self.count) * u128::from(percent)).div_ceil(100);
        let mut below = 0u128;
        (0u64..)
            .zip(&self.cells)
            .find(|(_, count)| {
                below += u128::from(**count);
                below >= rank
            })
            .map(|(cell, _)| Self::value(cell).min(self.largest))
    }

    /// The median, as [`percentile`](Self::percentile) gives it.
    pub fn median(&self) -> Option<u64> {
        self.percentile(50)
    }

    /// The largest value, exactly.
    pub fn max(&self) -> Option<u64> {
        (self.count > 0).then_some(self.largest)
    }

    /// The mean, to three decimals.
    pub fn mean(&self) -> Option<f64> {
        #[allow(clippy::cast_precision_loss)]
        (self.count > 0).then(|| three_decimals(self.total as f64 / self.count as f64))
    }

    fn json(&self) -> Value {
        json!({"mean": self.mean(), "median": self.median(), "max": self.max()})
    }
}

fn three_decimals(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

/// The requests a tool or a rule caused, and how they were answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// The requests.
    pub requests: u64,
    /// Those a person approved.
    pub approved: u64,
    /// Those a person denied.
    pub denied: u64,
}

impl Tally {
    /// Approved among those answered, to three decimals; `None` when nobody
    /// answered.
    #[allow(clippy::cast_precision_loss)]
    pub fn approve_rate(&self) -> Option<f64> {
        let answered = self.approved + self.denied;
        (answered > 0).then(|| three_decimals(self.approved as f64 / answered as f64))
    }

    fn add(&mut self, end: End) {
        self.requests += 1;
        self.approved += u64::from(end == End::Approved);
        self.denied += u64::from(end == End::Denied);
    }
}

/// How a request ended, as far as the journal says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Approved,
    Denied,
    Expired,
    /// Its run has ended, and nobody's answer is recorded.
    Unanswered,
    /// Its run has not ended.
    Open,
}

/// The report (cli.md, `callgate runs stats`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stats {
    /// The runs it is about.
    pub window: Window,
    /// How many runs.
    pub runs: u64,
    /// Runs with at least one request.
    pub runs_with_requests: u64,
    /// Runs whose journal does not verify: they are counted all the same.
    pub chain_broken: u64,
    /// The ids of the first [`BROKEN_NAMED`] of those. Not in the report.
    pub broken_runs: Vec<String>,
    /// Runs that `too_many_denials` ended (APP-008).
    pub too_many_denials: u64,
    /// Runs whose script was refused at its plan preview (#510).
    pub refused_at_preview: u64,
    /// Requests about one call.
    pub call_requests: u64,
    /// Requests about a script's plan.
    pub plan_requests: u64,
    /// Every request, with how those answered were.
    pub requests: Tally,
    /// Requests that expired.
    pub expired: u64,
    /// Requests with no answer in a run that has ended.
    pub unanswered: u64,
    /// Requests with no answer in a run that has not ended.
    pub open: u64,
    /// Requests of each run.
    pub per_run: Spread,
    /// Requests of each run that has one.
    pub per_asking_run: Spread,
    /// From asked to answered, of each request a person answered.
    pub time_to_decide_ms: Spread,
    /// Each tool's requests, most first.
    pub by_tool: Vec<(String, Tally)>,
    /// The requests each rule matched, most first: a rule that allows can be
    /// here beside the one that asked.
    pub by_rule: Vec<(String, Tally)>,
    /// Grants given in these runs.
    pub grants_given: u64,
    /// Grants that covered no call of these runs.
    pub grants_covering_none: u64,
    /// The calls each grant covered.
    pub calls_covered: Spread,
    /// Denials of each run, as `runs list` counts them.
    pub denials_per_run: Spread,
    /// Requests approved in under 2 seconds.
    pub approved_quickly: u64,
    /// The longest unbroken row of approvals by one approver.
    pub longest_approval_row: u64,
}

impl Stats {
    /// The `--json` document.
    pub fn json(&self) -> Value {
        let list = |key: &str, rows: &[(String, Tally)]| -> Vec<Value> {
            rows.iter()
                .map(|(name, tally)| {
                    json!({key: name, "requests": tally.requests, "approved": tally.approved,
                           "denied": tally.denied, "approve_rate": tally.approve_rate()})
                })
                .collect()
        };
        let times = &self.time_to_decide_ms;
        json!({
            "since_ms": self.window.since_ms,
            "until_ms": self.window.until_ms,
            "runs": {
                "total": self.runs, "with_requests": self.runs_with_requests,
                "chain_broken": self.chain_broken, "too_many_denials": self.too_many_denials,
                "refused_at_preview": self.refused_at_preview,
            },
            "requests": {
                "total": self.requests.requests,
                "call": self.call_requests, "plan": self.plan_requests,
                "approved": self.requests.approved, "denied": self.requests.denied,
                "expired": self.expired, "unanswered": self.unanswered, "open": self.open,
                "approve_rate": self.requests.approve_rate(),
                "per_run": self.per_run.json(), "per_asking_run": self.per_asking_run.json(),
            },
            "time_to_decide_ms": {
                "count": times.count, "median": times.median(),
                "p90": times.percentile(90), "max": times.max(),
            },
            "by_tool": list("tool", &self.by_tool),
            "by_rule": list("rule", &self.by_rule),
            "grants": {
                "given": self.grants_given, "covered_none": self.grants_covering_none,
                "calls_covered": {
                    "total": count(self.calls_covered.total), "mean": self.calls_covered.mean(),
                    "median": self.calls_covered.median(), "max": self.calls_covered.max(),
                },
            },
            "denials": {
                "total": count(self.denials_per_run.total), "per_run": self.denials_per_run.json(),
            },
            "fatigue": {
                "approved_under_2s": self.approved_quickly,
                "longest_approval_row": self.longest_approval_row,
            },
        })
    }
}

/// A sum of counts, as JSON's integers are read.
pub fn count(sum: u128) -> u64 {
    u64::try_from(sum).unwrap_or(u64::MAX)
}

/// What one ask or approval item names: its tool, and the rules that
/// matched.
type Named<'a> = (BTreeSet<&'a str>, BTreeSet<&'a str>);

/// What is counted while the journal is read.
#[derive(Default)]
struct Counting {
    stats: Stats,
    tools: BTreeMap<String, Tally>,
    rules: BTreeMap<String, Tally>,
    /// Each grant met: whether it was given in the window, and the calls it
    /// covered there.
    grants: HashMap<String, (bool, u64)>,
}

impl Counting {
    /// Counts run `id`, if it is in the window.
    fn run(&mut self, id: &str, found: &CheckedEntries) {
        let start = found
            .entries
            .first()
            .filter(|entry| entry.kind == EntryKind::RunStarted);
        if !self.stats.window.holds(start.map(|entry| &entry.data)) {
            return;
        }
        self.stats.runs += 1;
        if found.broken.is_some() {
            self.stats.chain_broken += 1;
            if self.stats.broken_runs.len() < BROKEN_NAMED {
                self.stats.broken_runs.push(id.to_owned());
            }
        }
        let run = Run::of(&found.entries);
        let before = self.stats.requests.requests;
        for (plan, named, end) in &run.answered {
            self.request(*plan, named, *end);
        }
        // What has no answer: a call whose last word is an ask, one refused
        // by a request whose row could not be read, and a plan still waited
        // for, unless it could not be asked.
        let end = if run.ended {
            End::Unanswered
        } else {
            End::Open
        };
        for named in run.asking.values() {
            self.request(false, named, end);
        }
        for (id, named) in &run.refused_by {
            if run.unreadable.contains(id) {
                self.request(false, named, end);
            }
        }
        if run.plan_waits && run.code != Some("approval_unavailable") {
            self.request(true, &Named::default(), end);
        }

        let stats = &mut self.stats;
        let asked = stats.requests.requests - before;
        stats.per_run.add(asked);
        if asked > 0 {
            stats.runs_with_requests += 1;
            stats.per_asking_run.add(asked);
        }
        for ms in run.decided_in {
            stats.time_to_decide_ms.add(ms);
        }
        stats.approved_quickly += run.quick;
        let denials = run.denied.values().filter(|denied| **denied).count();
        stats.denials_per_run.add(denials as u64);
        stats.too_many_denials += u64::from(run.code == Some("too_many_denials"));
        stats.refused_at_preview += u64::from(run.refused_at_preview);
        for grant in run.given {
            self.grants.entry(grant.to_owned()).or_default().0 = true;
        }
        for grant in run.covered.into_values() {
            self.grants.entry(grant.to_owned()).or_default().1 += 1;
        }
    }

    /// Counts one request, and once for each tool and rule it names.
    fn request(&mut self, plan: bool, (tools, rules): &Named<'_>, end: End) {
        let stats = &mut self.stats;
        *if plan {
            &mut stats.plan_requests
        } else {
            &mut stats.call_requests
        } += 1;
        stats.requests.add(end);
        match end {
            End::Approved | End::Denied => {}
            End::Expired => stats.expired += 1,
            End::Unanswered => stats.unanswered += 1,
            End::Open => stats.open += 1,
        }
        for (names, tallies) in [(tools, &mut self.tools), (rules, &mut self.rules)] {
            for name in names {
                if let Some(tally) = tallies.get_mut(*name) {
                    tally.add(end);
                } else {
                    tallies.entry((*name).to_owned()).or_default().add(end);
                }
            }
        }
    }

    fn done(mut self, longest_approval_row: u64) -> Stats {
        for (given, covered) in self.grants.into_values() {
            self.stats.grants_given += u64::from(given);
            self.stats.grants_covering_none += u64::from(covered == 0);
            self.stats.calls_covered.add(covered);
        }
        // Most requests first, then by name.
        let most_first = |tallies: BTreeMap<String, Tally>| {
            let mut rows: Vec<_> = tallies.into_iter().collect();
            rows.sort_by_key(|(_, tally)| std::cmp::Reverse(tally.requests));
            rows
        };
        self.stats.by_tool = most_first(self.tools);
        self.stats.by_rule = most_first(self.rules);
        self.stats.longest_approval_row = longest_approval_row;
        self.stats
    }
}

/// What one run's entries say.
#[derive(Default)]
struct Run<'a> {
    /// Its requests with an `approval` record: whether it is a plan's, what
    /// it names, and how it ended.
    answered: Vec<(bool, Named<'a>, End)>,
    /// The calls, by sequence, whose last word is an ask: asked, or about to
    /// be, and not answered.
    asking: BTreeMap<u64, Named<'a>>,
    /// The denials that name a request, by its id.
    refused_by: Vec<(&'a str, Named<'a>)>,
    /// The requests that ended because their row could not be read (#588).
    unreadable: BTreeSet<&'a str>,
    plan_waits: bool,
    /// The time to decide of each answered request.
    decided_in: Vec<u64>,
    quick: u64,
    /// Whether each call's last decision, by sequence, is a denial: what
    /// `runs list` counts as the run's denials.
    denied: BTreeMap<u64, bool>,
    given: BTreeSet<&'a str>,
    /// The grant that covered each call, by sequence, when its last decision
    /// is one a grant allowed: a resumed run decides a call again.
    covered: BTreeMap<u64, &'a str>,
    refused_at_preview: bool,
    ended: bool,
    code: Option<&'a str>,
}

impl<'a> Run<'a> {
    fn of(entries: &'a [Entry]) -> Self {
        let mut run = Self::default();
        let mut recorded = BTreeSet::new();
        for Entry { kind, data, .. } in entries {
            match kind {
                EntryKind::Decision => run.decision(data),
                EntryKind::Approval => {
                    let first = data["approval_id"]
                        .as_str()
                        .is_none_or(|id| recorded.insert(id));
                    run.approval(data, first);
                }
                EntryKind::ApprovalInvalid
                    if matches!(data["reason"].as_str(), Some("undecodable" | "wrong_type")) =>
                {
                    run.unreadable.extend(data["approval_id"].as_str());
                }
                // Its run ended before it was asked about.
                EntryKind::Result if data["reason"] == "not_sent" => {
                    if let Some(sequence) = data["sequence"].as_u64() {
                        run.asking.remove(&sequence);
                    }
                }
                EntryKind::RunState if data["state"] == "awaiting_plan_approval" => {
                    run.plan_waits = true;
                }
                EntryKind::Grant => run.given.extend(data["grant_id"].as_str()),
                EntryKind::SiteRefused => run.refused_at_preview = true,
                EntryKind::RunFinished => {
                    run.ended = true;
                    run.code = data["code"].as_str();
                }
                _ => {}
            }
        }
        run
    }

    fn decision(&mut self, data: &'a Value) {
        let Some(sequence) = data["sequence"].as_u64() else {
            return;
        };
        let verdict = data["verdict"].as_str();
        self.denied.insert(sequence, verdict == Some("deny"));
        self.covered.remove(&sequence);
        let named = || named(std::iter::once(data));
        if verdict == Some("ask") {
            self.asking.insert(sequence, named());
            return;
        }
        self.asking.remove(&sequence);
        if verdict == Some("deny")
            && let Some(id) = data["approval_id"].as_str()
        {
            self.refused_by.push((id, named()));
        }
        if data["allowed_by"] == "grant"
            && let Some(grant) = data["grant_id"].as_str()
        {
            self.covered.insert(sequence, grant);
        }
    }

    /// An `approval` record, `first` of its request's: two processes may
    /// each write one.
    fn approval(&mut self, data: &'a Value, first: bool) {
        let plan = data["kind"] == "plan";
        let items = || data["items"].as_array().into_iter().flatten();
        if plan {
            self.plan_waits = false;
        }
        for sequence in items().filter_map(|item| item["sequence"].as_u64()) {
            self.asking.remove(&sequence);
        }
        let end = match data["response"].as_str() {
            Some("approved") => End::Approved,
            Some("denied") => End::Denied,
            Some("expired") => End::Expired,
            _ => return,
        };
        if !first {
            return;
        }
        // A plan lists the sites that nobody is asked about too.
        let asking = named(items().filter(|item| item["verdict"] == "ask"));
        self.answered.push((plan, asking, end));
        if end == End::Expired {
            return;
        }
        if let Some(ms) = data["latency_ms"].as_u64() {
            self.decided_in.push(ms);
            self.quick += u64::from(end == End::Approved && ms < QUICK_MS);
        }
    }
}

fn named<'a>(items: impl Iterator<Item = &'a Value>) -> Named<'a> {
    let mut named = Named::default();
    for item in items {
        named.0.extend(item["tool"].as_str());
        let rules = item["rules"].as_array().into_iter().flatten();
        named.1.extend(rules.filter_map(Value::as_str));
    }
    named
}

/// The longest unbroken row of approvals by one approver, in the order the
/// journal holds them: that approver's denial ends a row; an expiry, or
/// anyone else's answer, does not.
async fn longest_row(reader: &Reader, window: Window) -> Result<u64, RunsError> {
    let mut rows: HashMap<String, u64> = HashMap::new();
    let mut longest = 0;
    let mut after = i64::MIN;
    loop {
        let page = reader
            .approvals_after(after, PAGE, !window.is_open())
            .await?;
        let Some(last) = page.last() else {
            return Ok(longest);
        };
        after = last.row;
        for stored in &page {
            let Some(entry) = &stored.entry else { continue };
            if !window.holds(stored.start.as_ref()) {
                continue;
            }
            let approver = entry.data["approver"].as_str().unwrap_or_default();
            match entry.data["response"].as_str() {
                Some("approved") => {
                    let row = rows.entry(approver.to_owned()).or_default();
                    *row += 1;
                    longest = longest.max(*row);
                }
                Some("denied") => {
                    rows.remove(approver);
                }
                _ => {}
            }
        }
    }
}

/// The report of the runs in `window`.
pub async fn stats(reader: &Reader, window: Window) -> Result<Stats, RunsError> {
    let mut counting = Counting::default();
    counting.stats.window = window;
    let mut after = String::new();
    while let Some(last) = reader
        .each_run(&after, PAGE, |id, found| counting.run(id, found))
        .await?
    {
        after = last;
    }
    let longest = longest_row(reader, window).await?;
    Ok(counting.done(longest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 5 on #698: exact up to 1,023, and within 0.1% above, at the
    /// edges of every cell size up to the largest value there is.
    #[test]
    fn app_009_a_value_read_back_is_exact_or_within_a_thousandth() {
        let edges = (10..64).flat_map(|power| {
            let two = 1u64 << power;
            [two - 1, two, two + 1, two + two / 3]
        });
        for value in (0..5_000).chain(edges).chain([u64::MAX]) {
            let back = Spread::value(Spread::cell(value));
            assert!(
                back.abs_diff(value) <= value / 1_000,
                "{value} is read back as {back}"
            );
        }
    }

    /// The table's size does not depend on how much it counted.
    #[test]
    fn app_009_the_table_of_values_has_a_fixed_size() {
        let mut spread = Spread::default();
        spread.add(u64::MAX);
        assert!(
            spread.cells.len() <= 1_024 + 54 * 512,
            "{}",
            spread.cells.len()
        );
        assert_eq!(spread.max(), Some(u64::MAX));
        // The middle of a cell is never given as more than the largest value.
        let mut one = Spread::default();
        one.add(1_024);
        assert_eq!(one.median(), Some(1_024));
    }
}
