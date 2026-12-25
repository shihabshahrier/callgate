//! #407 (the architect's ruling, 8071758161): a plan request's body stays
//! within the callback's 1 MiB whatever the policy holds. What does not fit
//! gives way in a fixed order: offers first, then sites from the end. A site
//! that is not shown is not bound.
//!
//! The shapes are those measured on the issue (8067046506): each passed the
//! limit with no offer made, so the size rule of #289 could not help. The
//! engine is given them as they are, some past the caps `check` now holds,
//! since the bound is the engine's and leans on no cap.

use callgate_gate::approvals::{MAX_SHOWN_ARGUMENTS, MAX_VALUE_CHARS};
use proptest::prelude::*;

use super::*;

/// What a site's rules, labels and reason hold.
#[derive(Debug, Clone)]
struct Shape {
    reason: String,
    rules: usize,
    /// What a rule's id is filled with, after its number.
    fill: String,
    labels: usize,
    offers: bool,
}

impl Shape {
    fn new(reason: String, rules: usize, fill: String, labels: usize) -> Shape {
        Shape {
            reason,
            rules,
            fill,
            labels,
            offers: false,
        }
    }

    /// Small: a site a thousand of which fit.
    fn small() -> Shape {
        Shape::new("Refunds need a person.".to_owned(), 1, "r".repeat(8), 1)
    }

    /// `rules` rules of 64-byte ids.
    fn rules(rules: usize) -> Shape {
        Shape::new(String::new(), rules, "r".repeat(58), 3)
    }

    /// `item` with this shape's rules, labels and reason.
    fn on(&self, mut item: PlanItem) -> PlanItem {
        let rules: Vec<String> = (0..self.rules)
            .map(|n| format!("{n:06}{}", self.fill))
            .collect();
        let labels: Vec<String> = (0..self.labels)
            .map(|n| format!("l{n:05}{}", "x".repeat(26)))
            .collect();
        item.asked.rule = rules.first().cloned();
        item.asked.asking = rules.clone();
        item.asked.rules = rules;
        item.asked.reason = Some(self.reason.clone());
        item.asked.why = labels
            .iter()
            .map(|label| Taint::call(label.clone(), format!("shop.{}", "w".repeat(128)), None))
            .collect();
        item.asked.labels = labels;
        item.asked.scopes = if self.offers {
            vec!["run".to_owned(), "conversation".to_owned()]
        } else {
            Vec::new()
        };
        item
    }
}

/// The largest arguments a site has: a bound site's fill its 2,048 bytes, a
/// listed site's every value it shows.
fn largest(bound: bool) -> Value {
    let mut arguments = serde_json::Map::new();
    if !bound {
        let emoji = "😀".repeat(MAX_VALUE_CHARS);
        for key in 0..MAX_SHOWN_ARGUMENTS {
            arguments.insert(format!("z{key:02}"), json!([emoji]));
        }
        return Value::Object(arguments);
    }
    let mut list = Vec::new();
    loop {
        let mut longer = list.clone();
        longer.push(json!("\"".repeat(10)));
        let mut more = arguments.clone();
        more.insert("z".to_owned(), json!(longer));
        if !plan_binds_whole(&Value::Object(more)) {
            break;
        }
        list = longer;
    }
    arguments.insert("z".to_owned(), json!(list));
    Value::Object(arguments)
}

/// A plan of `total` sites of `shape` with the largest arguments, its first
/// 64 bound.
fn plan_of(shape: &Shape, total: usize) -> Vec<PlanItem> {
    let (bound, listed) = (largest(true), largest(false));
    (1..=total)
        .map(|line| {
            let binds = line <= MAX_BOUND_SITES;
            let arguments = if binds { &bound } else { &listed };
            let mut item = plan_item(line, arguments.clone(), "conditional", binds, &[]);
            item.asked.tool = format!("shop.{}", "t".repeat(128));
            shape.on(item)
        })
        .collect()
}

fn counted(items: &[PlanItem]) -> PlanSummary {
    PlanSummary {
        sites_total: items.len(),
        sites_shown: items.len(),
        unresolved: 0,
    }
}

/// The lines of the sites `body` shows, in its order.
fn lines_shown(body: &Value) -> Vec<u64> {
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["site"]["line"].as_u64().expect("a line"))
        .collect()
}

/// The lines of the sites `text` shows, in its order: each site's text says
/// `line <n> · ` once.
fn lines_in_text(text: &str) -> Vec<u64> {
    text.lines()
        .filter_map(|line| {
            let (before, after) = line.split_once("line ")?;
            // A listed site's number is before it, a bound site's nothing.
            let number = before.trim();
            if !number.is_empty() && number.parse::<u64>().is_err() {
                return None;
            }
            after.split_once(" · ")?.0.parse().ok()
        })
        .collect()
}

/// What holds of every plan request, cut or not: its body is within the
/// limit; it shows its first K sites, the same K in the body, the text, the
/// MCP form and the sealed items; and it counts the others of its `total`.
/// Returns K and the body's bytes.
fn assert_bounded(name: &str, row: &ApprovalRow, total: usize) -> (usize, usize) {
    let body = body::request_body(row);
    let size = body.to_string().len();
    assert!(
        size <= callback::MAX_REQUEST_BYTES,
        "{name}: the body is {size} bytes"
    );
    let shown = row.items.len();
    let first: Vec<u64> = (1..=shown as u64).collect();
    assert_eq!(lines_shown(&body), first, "{name}: the body's sites");
    assert_eq!(lines_in_text(&row.text), first, "{name}: the text's sites");
    let form = mcp::elicitation(row);
    assert_eq!(
        lines_in_text(form["message"].as_str().expect("a message")),
        first,
        "{name}: the MCP form's sites"
    );
    assert_eq!(body["sites_total"], json!(total), "{name}");
    assert_eq!(body["sites_shown"], json!(shown), "{name}");
    let hidden = total - shown;
    let said = match hidden {
        0 => None,
        1 => Some("  1 more site not shown; each is decided when it runs\n".to_owned()),
        more => Some(format!(
            "  {more} more sites not shown; each is decided when it runs\n"
        )),
    };
    match said {
        Some(said) => assert_eq!(row.text.matches(&said).count(), 1, "{name}: {said}"),
        None => assert!(!row.text.contains("not shown"), "{name}"),
    }
    (shown, size)
}

/// Each "no" row of the issue's table: 320 sites past the limit with no
/// offer. The first K are shown, as many as fit, and the others counted.
#[tokio::test]
async fn app_001_a_plan_past_the_bodys_limit_shows_its_first_sites_and_counts_the_rest() {
    let ids = |fill: &str| fill.repeat(58);
    let shapes = [
        (
            "a reason of 256 emoji",
            Shape::new("😀".repeat(256), 4, ids("r"), 3),
        ),
        (
            "a reason of 256 control characters",
            Shape::new("\u{1}".repeat(256), 4, ids("r"), 3),
        ),
        (
            "rule ids of emoji",
            Shape::new(String::new(), 4, ids("😀"), 3),
        ),
        ("12 rules", Shape::rules(12)),
        ("40 rules", Shape::rules(40)),
        ("13 labels", Shape::new(String::new(), 4, ids("r"), 13)),
        ("40 labels", Shape::new(String::new(), 4, ids("r"), 40)),
    ];
    let total = MAX_BOUND_SITES + MAX_LISTED_SITES;
    let fixture = &fixtures().await[0].1;
    for (name, shape) in shapes {
        let items = plan_of(&shape, total);
        let summary = counted(&items);
        let pending = fixture
            .engine
            .request_plan("run_1", items, summary, "code", NOW_MS)
            .await
            .expect("requested");
        let (shown, size) = assert_bounded(name, &pending.row, total);
        assert!((1..total).contains(&shown), "{name}: {shown} sites shown");
        // As many as fit: the room left holds no site like the last one, by
        // what that one takes in the body, its item and its part of the text.
        let body = body::request_body(&pending.row);
        let item = body["items"][shown - 1].to_string().len();
        let from = pending
            .text
            .find(&format!("\n  {shown}  "))
            .expect("the last site's text");
        let to = pending
            .text
            .find(&format!("\n  {} more site", total - shown))
            .expect("the counted sites");
        let text = json!(pending.text[from..to]).to_string().len();
        let room = callback::MAX_REQUEST_BYTES - size;
        assert!(
            room < item + text + 64,
            "{name}: {room} bytes were left, and a site takes {}",
            item + text
        );
    }
}

/// The sites shown are a prefix: the first that does not fit ends the list,
/// and no later, smaller site is shown past it.
#[tokio::test]
async fn app_001_the_first_site_that_does_not_fit_ends_the_list() {
    let huge = Shape::rules(9_000);
    let items: Vec<PlanItem> = (1..=20)
        .map(|line| {
            let item = plan_item(line, json!({"order": line}), "conditional", true, &[]);
            if line == 11 {
                huge.on(item)
            } else {
                Shape::small().on(item)
            }
        })
        .collect();
    let fixture = &fixtures().await[0].1;
    let pending = fixture
        .engine
        .request_plan("run_1", items.clone(), counted(&items), "code", NOW_MS)
        .await
        .expect("requested");
    let (shown, _) = assert_bounded("one huge site", &pending.row, 20);
    assert_eq!(shown, 10, "the sites before the one that does not fit");
}

/// A site past the cut is not bound: approving the plan answers no call of
/// it, nothing of it is in the stored request, and the last site shown is
/// bound as before.
#[tokio::test]
async fn app_001_a_site_past_the_cut_is_not_bound() {
    for (name, fixture) in fixtures().await {
        let arguments = |line: usize| json!({"order": format!("o-{line}-end")});
        let items: Vec<PlanItem> = (1..=20)
            .map(|line| Shape::rules(1_000).on(plan_item(line, arguments(line), "once", true, &[])))
            .collect();
        let pending = fixture
            .engine
            .request_plan("run_1", items.clone(), counted(&items), "code", NOW_MS)
            .await
            .expect("requested");
        let (shown, _) = assert_bounded(name, &pending.row, 20);
        assert!((1..20).contains(&shown), "{name}: {shown} sites shown");
        let id = pending.approval_id.clone();
        let stored = fixture
            .store
            .approval(&id)
            .await
            .expect("read")
            .expect("stored");
        assert_eq!(stored.items.len(), shown, "{name}: the sealed items");
        let kept = format!("{stored:?}");
        for line in 1..=20 {
            assert_eq!(
                kept.contains(&format!("o-{line}-end")),
                line <= shown,
                "{name}: site {line} in the stored request"
            );
        }
        fixture
            .engine
            .answer(&id, Answer::Approve, "local", "terminal", NOW_MS + 1_000)
            .await
            .expect("approved");
        journal_decided(&fixture, &id, NOW_MS + 1_000).await;
        let rules = items[0].asked.asking.clone();
        for (line, bound) in [(shown, true), (shown + 1, false), (20, false)] {
            let permit = fixture
                .engine
                .permit_plan(&id, &refund(&arguments(line)), &rules, NOW_MS + 2_000)
                .await;
            assert_eq!(permit.is_some(), bound, "{name}: site {line} of {shown}");
        }
    }
}

/// Offers give way before any site: a plan cut to its first sites offers no
/// grant, says so, and counts what it left out of the sites it shows.
#[tokio::test]
async fn app_004_a_plan_cut_to_its_first_sites_offers_no_grant() {
    let mut shape = Shape::rules(1_000);
    shape.offers = true;
    let items: Vec<PlanItem> = (1..=20)
        .map(|line| shape.on(plan_item(line, json!({"order": line}), "once", true, &[])))
        .collect();
    let fixture = &fixtures().await[0].1;
    let pending = fixture
        .engine
        .request_plan("run_1", items.clone(), counted(&items), "code", NOW_MS)
        .await
        .expect("requested");
    let (shown, _) = assert_bounded("offers", &pending.row, 20);
    assert!((1..20).contains(&shown), "{shown} sites shown");
    let body = body::request_body(&pending.row);
    assert!(
        body["items"]
            .as_array()
            .expect("items")
            .iter()
            .all(|item| item.get("offer").is_none())
    );
    assert_eq!(body["offers_left_out"], json!(shown));
    assert!(
        pending.text.contains(&format!(
            "No site offers a grant: the request is at its size limit ({shown} left out)"
        )),
        "{}",
        pending.text.lines().last().unwrap_or_default()
    );
}

/// A plan whose first site alone passes the limit has no request: it is an
/// error, for a run that waits here and for one stored while it waits, and
/// nothing is stored.
#[tokio::test]
async fn app_001_a_plan_whose_first_site_does_not_fit_is_refused_and_nothing_stored() {
    for (name, fixture) in fixtures().await {
        let site = |line| plan_item(line, json!({"order": line}), "once", true, &[]);
        let items = vec![Shape::rules(9_000).on(site(1)), Shape::small().on(site(2))];
        let summary = counted(&items);
        let asked = fixture
            .engine
            .request_plan("run_1", items.clone(), summary, "code", NOW_MS)
            .await;
        assert!(asked.is_err(), "{name}: a request was made");
        let stored = fixture
            .store
            .pending_approvals(NOW_MS)
            .await
            .expect("listed");
        assert!(stored.is_empty(), "{name}: {} stored", stored.len());
        assert!(
            fixture
                .engine
                .prepare_plan("run_1", items, summary, "code", NOW_MS, true)
                .is_err(),
            "{name}: a stored run's request was made"
        );
    }
}

/// A retry on another `serve` derives the plan again, whole: it matches the
/// request that was cut, by the same sites, and does not once a shown site,
/// or how many there are, has changed.
#[tokio::test]
async fn app_001_a_cut_plan_matches_the_plan_it_was_made_from() {
    let site = |line: usize, order: usize| {
        Shape::rules(1_000).on(plan_item(line, json!({"order": order}), "once", true, &[]))
    };
    let items: Vec<PlanItem> = (1..=20).map(|line| site(line, line)).collect();
    let fixture = &fixtures().await[0].1;
    let engine = &fixture.engine;
    let row = engine
        .request_plan("run_1", items.clone(), counted(&items), "code", NOW_MS)
        .await
        .expect("requested")
        .row;
    assert_bounded("cut", &row, 20);
    assert!(engine.plan_matches(&row, &items, &counted(&items)));
    let mut changed = items.clone();
    changed[0] = site(1, 99);
    assert!(!engine.plan_matches(&row, &changed, &counted(&changed)));
    // A site past the cut was only counted: the person saw nothing of it and
    // the answer binds nothing of it, so its call asks for itself.
    let mut past = items.clone();
    past[19] = site(20, 99);
    assert!(engine.plan_matches(&row, &past, &counted(&past)));
    let mut longer = items.clone();
    longer.push(site(21, 21));
    assert!(!engine.plan_matches(&row, &longer, &counted(&longer)));
    // As many sites as were shown, and no more: another plan.
    let shorter = items[..row.items.len()].to_vec();
    assert!(!engine.plan_matches(&row, &shorter, &counted(&shorter)));
}

/// What fills ids and reasons: plain, two bytes as JSON, six bytes as JSON
/// (refused by `check`, not by the engine), four bytes, and three bytes the
/// text writes as eight characters.
const FILLS: [&str; 5] = ["r", "\"", "\u{1}", "😀", "\u{202e}"];

proptest! {
    #![proptest_config(ProptestConfig {
        // Each case writes a request of up to 1 MiB several times.
        cases: 24,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Any number of rules and labels, ids and reasons at their caps in any
    /// bytes, offers or none: the body never passes the limit, and what it
    /// shows is a prefix with the rest counted.
    #[test]
    fn app_001_no_plans_body_passes_the_limit(
        total in 1..=MAX_BOUND_SITES + MAX_LISTED_SITES,
        rules in 1..100_usize,
        labels in 0..60_usize,
        id in 0..FILLS.len(),
        reason in 0..FILLS.len(),
        offers in any::<bool>(),
    ) {
        // The most of `fill` in `bytes` bytes.
        let filled = |fill: &str, bytes: usize| fill.repeat(bytes / fill.len());
        let shape = Shape {
            reason: filled(FILLS[reason], 256),
            rules,
            fill: filled(FILLS[id], 58),
            labels,
            offers,
        };
        // Small arguments: the largest take most of a debug build's time to
        // escape, and the table's test has them.
        let items: Vec<PlanItem> = (1..=total)
            .map(|line| {
                let binds = line <= MAX_BOUND_SITES;
                shape.on(plan_item(line, json!({"order": line}), "once", binds, &[]))
            })
            .collect();
        let summary = counted(&items);
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let fixture = runtime.block_on(fixtures()).remove(0).1;
        let pending = fixture
            .engine
            .prepare_plan("run_1", items, summary, "code", NOW_MS, false)
            .expect("one site at the caps fits");
        let (shown, _) = assert_bounded("any plan", &pending.row, total);
        prop_assert!(shown >= 1);
    }
}
