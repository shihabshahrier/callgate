//! APP-004 and APP-001: `Gate::asking`, which the host asks before `check`
//! so that an approved plan's site can answer the call, agrees with step 4
//! of `check` on the same grants (ruling 1 of 22 Dec on #289). A call that
//! a live grant covers is not asked about, so no plan site is spent on it,
//! and `check` allows it by the grant: one call spends one authority. A call
//! that no live grant covers is asked about under the rules `check` asks
//! with. A revoked grant is one the host leaves out of the live grants
//! (`RunState::grants`); the host's part is in the CLI's `scoped_grants`.

use callgate_gate::{Call, LiveGrant, Outcome, RunState};
use callgate_policy::labels::{LabelUse, pessimistic};
use callgate_policy::{Rule, Verdict};
use serde_json::{Map, json};

use crate::support::{FixedState as _, gate, policy};

/// Everything allowed, but a refund asks under `refunds`, and one over 100
/// under `large` too.
fn rules() -> callgate_policy::Policy {
    policy(vec![
        Rule::new("base", Verdict::Allow),
        Rule::new("refunds", Verdict::Ask).tools(["shop.refund"]),
        Rule::new("large", Verdict::Ask)
            .tools(["shop.refund"])
            .when("args.amount > 100"),
    ])
}

fn labels() -> Vec<LabelUse> {
    pessimistic()
}

fn label_names() -> Vec<String> {
    labels().into_iter().map(|used| used.label).collect()
}

fn grant(tool: &str, order: &str, rules: &[&str], labels: Vec<String>) -> LiveGrant {
    let mut constraints = Map::new();
    constraints.insert("order".to_owned(), json!(order));
    LiveGrant {
        grant_id: "grt_1".to_owned(),
        tool: tool.to_owned(),
        constraints,
        rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
        labels,
    }
}

fn refund(amount: u64) -> Call {
    Call::new("shop.refund", json!({"order": "o-1", "amount": amount})).labels(labels())
}

/// What `asking` says about `call` with `grants` live, and what `check`
/// then does: allowed by the grant (its id), or asked about under its
/// asking rules.
async fn both(
    call: &Call,
    grants: Vec<LiveGrant>,
) -> (Option<Vec<String>>, Result<String, Vec<String>>) {
    let (gate, in_force, log) = gate(rules());
    let gate = gate.approvals(true);
    let run = RunState::new("run_1").grants(grants);
    let asking = gate.asking_fixed(&in_force, call, &run).await;
    let checked = match gate.check_fixed(&in_force, call, &run).await {
        Outcome::Allowed(_) => {
            let records = log.records();
            let decision = records.last().expect("a decision");
            assert_eq!(
                decision.allowed_by.as_deref(),
                Some("grant"),
                "{decision:?}"
            );
            Ok(decision.grant_id.clone().expect("the grant's id"))
        }
        Outcome::NeedsApproval(ticket) => {
            let decision = ticket.decision();
            Err(decision
                .rules
                .iter()
                .filter(|rule| ["refunds", "large"].contains(&rule.as_str()))
                .cloned()
                .collect())
        }
        Outcome::Denied(decision) => panic!("denied: {decision:?}"),
    };
    (asking, checked)
}

#[tokio::test]
async fn app_004_asking_is_none_for_a_call_a_live_grant_covers_and_check_allows_it_by_that_grant() {
    let covering = grant("shop.refund", "o-1", &["refunds"], label_names());
    let (asking, checked) = both(&refund(5), vec![covering]).await;
    assert_eq!(asking, None, "a covered call is not asked about");
    assert_eq!(checked, Ok("grt_1".to_owned()));

    // Two rules ask, and the grant answered both.
    let both_rules = grant("shop.refund", "o-1", &["large", "refunds"], label_names());
    let (asking, checked) = both(&refund(500), vec![both_rules]).await;
    assert_eq!(asking, None);
    assert_eq!(checked, Ok("grt_1".to_owned()));
}

#[tokio::test]
async fn app_004_asking_names_its_rules_for_a_call_no_live_grant_covers_as_check_asks() {
    let mut fewer = label_names();
    fewer.pop();
    let cases: Vec<(&str, Call, Vec<LiveGrant>, Vec<&str>)> = vec![
        // A revoked grant: the host leaves it out of the live grants.
        (
            "no live grant (revoked)",
            refund(5),
            Vec::new(),
            vec!["refunds"],
        ),
        (
            "another value",
            refund(5),
            vec![grant("shop.refund", "o-2", &["refunds"], label_names())],
            vec!["refunds"],
        ),
        (
            "another tool",
            refund(5),
            vec![grant("shop.void", "o-1", &["refunds"], label_names())],
            vec!["refunds"],
        ),
        (
            "a rule it did not answer",
            refund(500),
            vec![grant("shop.refund", "o-1", &["refunds"], label_names())],
            vec!["refunds", "large"],
        ),
        (
            "a label its approver did not see",
            refund(5),
            vec![grant("shop.refund", "o-1", &["refunds"], fewer.clone())],
            vec!["refunds"],
        ),
        (
            "no constraint's argument",
            Call::new("shop.refund", json!({"amount": 5})).labels(labels()),
            vec![grant("shop.refund", "o-1", &["refunds"], label_names())],
            vec!["refunds"],
        ),
    ];
    for (case, call, grants, asks) in cases {
        let (asking, checked) = both(&call, grants).await;
        let mut asking =
            asking.unwrap_or_else(|| panic!("{case}: asking said the call is covered"));
        asking.sort();
        let mut asks: Vec<String> = asks.into_iter().map(str::to_owned).collect();
        asks.sort();
        assert_eq!(asking, asks, "{case}: the rules that ask");
        let mut checked = match checked {
            Ok(grant) => panic!("{case}: check allowed by {grant}"),
            Err(rules) => rules,
        };
        checked.sort();
        assert_eq!(checked, asks, "{case}: check asks under the same rules");
    }
}

/// Over every combination of what a grant can differ in, `asking` says a
/// call is covered exactly when `check` allows it by a grant.
#[tokio::test]
async fn app_004_asking_and_check_agree_on_every_grant() {
    let mut fewer = label_names();
    fewer.pop();
    let rule_sets: [&[&str]; 4] = [&[], &["refunds"], &["large"], &["large", "refunds"]];
    for amount in [5, 500] {
        for tool in ["shop.refund", "shop.void"] {
            for order in ["o-1", "o-2"] {
                for rules in rule_sets {
                    for seen in [label_names(), fewer.clone()] {
                        let case = format!("{amount} {tool} {order} {rules:?} {seen:?}");
                        let live = grant(tool, order, rules, seen);
                        let (asking, checked) = both(&refund(amount), vec![live]).await;
                        assert_eq!(
                            asking.is_none(),
                            checked.is_ok(),
                            "{case}: asking {asking:?}, check {checked:?}"
                        );
                    }
                }
            }
        }
    }
}
