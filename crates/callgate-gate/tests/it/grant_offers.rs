//! APP-004: a request's grant offer line, by G1 of the architect's review of
//! `8d148ea7` on #289. An offer is a standing permission, so every offer
//! line, a plan site's or a single request's, is escaped by the plan's rule
//! (N5 of the re-check of #288): no character outside printable ASCII shows
//! raw, so where a key or a value ends is never its text's choice.
//!
//! The forged site: `shop.refund(order='o-1” and amount==5 for this run,
//! answering refunds] [“', amount=x)`. Shown raw, its offer reads as two
//! equalities, `order=="o-1"` and `amount==5`, for this run; the real grant
//! is the whole string for `order` and any `amount`.

use std::collections::HashSet;

use callgate_gate::approvals::{
    BoundArgs, Item, MAX_VALUE_CHARS, Offer, PlanSite, PlanSummary, PlanView, Request,
    offer_constraints, render_plan_with_offers, render_with_offers,
};
use callgate_gate::args_hash;
use serde_json::{Map, Value, json};

/// 2026-11-06T16:30:00Z, in milliseconds.
const NOW_MS: u64 = 1_793_982_600_000;

/// The forged value: U+201D and U+201C pass for the quotes around it.
const FORGED: &str = "o-1\u{201d} and amount==5 for this run, answering refunds] [\u{201c}";

fn request(arguments: Value) -> Request {
    Request {
        approval_id: "apr_8f2c".to_owned(),
        run_id: "run_8f2c".to_owned(),
        user: "local".to_owned(),
        expires_at_ms: NOW_MS + 600_000,
        items: vec![Item {
            tool: "shop.refund".to_owned(),
            args: BoundArgs::Hash(args_hash(&arguments)),
            arguments,
            labels: vec!["write".to_owned()],
            rule: Some("refunds".to_owned()),
            reason: None,
            why: Vec::new(),
        }],
    }
}

/// The grant `order == FORGED`, answering `refunds`, in the run's scope.
fn offer() -> Offer {
    let mut constraints = Map::new();
    constraints.insert("order".to_owned(), json!(FORGED));
    Offer {
        constraints,
        rules: vec!["refunds".to_owned()],
        scopes: vec!["run".to_owned()],
    }
}

/// The one line of `text` that offers a grant.
fn offer_line(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("[grant"))
        .collect();
    assert_eq!(lines.len(), 1, "one offer line:\n{text}");
    lines[0].to_owned()
}

/// `line` with every quoted span (escapes included) removed.
fn unquoted(line: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in line.chars() {
        match (quoted, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (true, false, '"') => quoted = false,
            (true, false, _) => {}
            (false, _, '"') => quoted = true,
            (false, _, c) => out.push(c),
        }
    }
    out
}

/// The offer line holds printable ASCII only, and outside its quoted values
/// exactly one `==`: the grant's one constraint.
fn assert_escaped(line: &str) {
    assert!(
        line.chars().all(|c| matches!(c, ' '..='~')),
        "a raw character outside printable ASCII: {line}"
    );
    assert_eq!(
        unquoted(line).matches("==").count(),
        1,
        "one `==` for the grant's one constraint: {line}"
    );
    assert!(
        line.contains("\\u{201d}") && line.contains("\\u{201c}"),
        "the quote-like characters are shown escaped: {line}"
    );
}

#[test]
fn app_004_a_single_requests_offer_line_is_escaped_by_the_plan_rule() {
    let text = render_with_offers(
        &request(json!({"order": FORGED, "amount": 5})),
        &[Some(offer())],
        NOW_MS,
    );
    assert_escaped(&offer_line(&text));
}

#[test]
fn app_004_a_plan_sites_offer_line_is_escaped_by_the_plan_rule() {
    let plan = PlanView {
        summary: PlanSummary {
            sites_total: 1,
            sites_shown: 1,
            unresolved: 0,
        },
        sites: vec![PlanSite {
            line: 1,
            column: 1,
            context: "once".to_owned(),
            verdict: "ask".to_owned(),
            depends: false,
            bound: false,
            dynamic: vec!["amount".to_owned()],
            positional: Vec::new(),
            mapping: Vec::new(),
        }],
    };
    let text = render_plan_with_offers(
        &request(json!({"order": FORGED, "amount": "dynamic(x)"})),
        &plan,
        &[Some(offer())],
        NOW_MS,
    );
    assert_escaped(&offer_line(&text));
}

/// G6 of the review of `8d148ea7` on #289: a listed site's line shows no
/// labels, while its grant carries the preview's (a `when` on a dynamic
/// argument counts as holding). Its offer line names them, so a later call
/// that adds a label, and asks again, is one the person could foresee.
#[test]
fn app_004_a_listed_sites_offer_names_the_labels_its_grant_carries() {
    let mut listed = request(json!({"order": "o-1", "amount": "dynamic(x)"}));
    listed.items[0].labels = vec!["egress".to_owned(), "public".to_owned()];
    let plan = PlanView {
        summary: PlanSummary {
            sites_total: 1,
            sites_shown: 1,
            unresolved: 0,
        },
        sites: vec![PlanSite {
            line: 1,
            column: 1,
            context: "once".to_owned(),
            verdict: "ask".to_owned(),
            depends: true,
            bound: false,
            dynamic: vec!["amount".to_owned()],
            positional: Vec::new(),
            mapping: Vec::new(),
        }],
    };
    let mut constraints = Map::new();
    constraints.insert("order".to_owned(), json!("o-1"));
    let offer = Offer {
        constraints,
        rules: vec!["refunds".to_owned()],
        scopes: vec!["run".to_owned()],
    };
    let text = render_plan_with_offers(&listed, &plan, &[Some(offer.clone())], NOW_MS);
    let line = offer_line(&text);
    assert!(
        line.contains("with labels egress, public"),
        "the offer names its grant's labels: {line}"
    );
    // With none, it says nothing of labels.
    listed.items[0].labels.clear();
    let text = render_plan_with_offers(&listed, &plan, &[Some(offer)], NOW_MS);
    assert!(!offer_line(&text).contains("labels"), "{text}");
}

/// Item 7 of the architect's review of `2d47678b` on #289, by kind since
/// #403: an item's `arguments` are its named ones only (a site's positions
/// and mappings are kept apart, in its `PlanSite`), so every key there is a
/// property, and a property named `#1` or `**` is offered like any other.
/// That a site's position or mapping is never offered is
/// `site_markers::app_001_a_position_or_a_mapping_is_never_offered`.
#[test]
fn app_004_a_property_named_like_a_marker_is_offered_like_any_other() {
    let offered = offer_constraints(
        &json!({"#1": "o-1", "**": "x", "amount": 5}),
        &HashSet::new(),
    )
    .expect("an offer");
    assert_eq!(
        Value::Object(offered),
        json!({"#1": "o-1", "**": "x", "amount": 5})
    );
}

/// Item 8 of the architect's review of `2d47678b` on #289: nobody consents
/// to a constraint they did not see whole, on a single request too. A
/// value the offer line would cut is not offered, and the line says that
/// argument is left free.
#[test]
fn app_004_a_value_shown_cut_is_not_offered_and_is_left_free() {
    let arguments = json!({"order": "x".repeat(MAX_VALUE_CHARS + 1), "amount": 5});
    let offered = offer_constraints(&arguments, &HashSet::new()).expect("an offer");
    assert_eq!(Value::Object(offered.clone()), json!({"amount": 5}));
    let offer = Offer {
        constraints: offered,
        rules: vec!["refunds".to_owned()],
        scopes: vec!["run".to_owned()],
    };
    let line = offer_line(&render_with_offers(
        &request(arguments),
        &[Some(offer)],
        NOW_MS,
    ));
    assert!(line.contains("amount==5"), "{line}");
    assert!(line.contains("left free: order"), "{line}");
    assert!(
        !line.contains("xxxxx"),
        "the cut value is on the line: {line}"
    );
}

/// Item 11 of the architect's review of `2d47678b` on #289: the offer
/// line's key filter. A key the plan rule would show escaped (a quote, or a
/// character outside printable ASCII) is not offered, as R8 refuses a key
/// the item's line shows other than it is.
#[test]
fn app_004_a_key_the_offer_line_escapes_is_not_offered() {
    let offered = offer_constraints(
        &json!({"ключ": "v", "a\"b": "v", "plain": "v"}),
        &HashSet::new(),
    )
    .expect("an offer");
    assert_eq!(Value::Object(offered), json!({"plain": "v"}));
}

/// G2 of the review of `8d148ea7` on #289: the bound is on what the offer
/// line shows, the ` and ` between constraints included. An offer of
/// exactly `MAX_OFFER_BYTES` is made; one byte more is not.
#[test]
fn app_004_an_offer_of_exactly_the_bound_is_made_and_one_byte_more_is_not() {
    use callgate_gate::approvals::{MAX_OFFER_BYTES, offer_shown_whole};
    let offer = |values: &[(&str, usize)]| -> Map<String, Value> {
        values
            .iter()
            .map(|(key, n)| ((*key).to_owned(), json!("v".repeat(*n))))
            .collect()
    };
    // `k==vv…`: the key, `==` and the value, unquoted (a word).
    assert!(offer_shown_whole(&offer(&[("k", MAX_OFFER_BYTES - 3)])));
    assert!(!offer_shown_whole(&offer(&[("k", MAX_OFFER_BYTES - 2)])));
    // `a==vv… and b==vv…`: 3 + n, 5, 3 + 40.
    let n = MAX_OFFER_BYTES - 3 - 5 - 3 - 40;
    assert!(offer_shown_whole(&offer(&[("a", n), ("b", 40)])));
    assert!(!offer_shown_whole(&offer(&[("a", n + 1), ("b", 40)])));
}
