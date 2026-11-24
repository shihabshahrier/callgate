//! Budgets and rate limits (GAT-007; gate.md, "How a decision is made",
//! step 5).
//!
//! A [`Budget`] says which calls it counts and how many it allows. Which
//! budgets apply to a call is decided here, without a clock or I/O; the
//! counting is the host's, in its store, with its clock (rulings 1 and 2 on
//! #211), and the gate reads the outcome as a fact.

use std::fmt;

use crate::ToolPattern;

/// The most calls one budget allows, and the most a rate allows per
/// interval (ruling 4 on #211).
pub const MAX_CALLS: u64 = 1_000_000;

/// What one counter of a budget counts (ruling 1 on #211).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BudgetScope {
    /// One run's matching calls, every matching tool sharing the counter.
    Run,
    /// The user's matching calls across runs and direct calls, every
    /// matching tool sharing the counter.
    User,
    /// One counter for each matching tool, across all runs and users.
    Tool,
}

impl BudgetScope {
    /// Every scope, as `[[budget]] scope` names them.
    pub const ALL: [BudgetScope; 3] = [BudgetScope::Run, BudgetScope::User, BudgetScope::Tool];

    /// `run`, `user` or `tool`.
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetScope::Run => "run",
            BudgetScope::User => "user",
            BudgetScope::Tool => "tool",
        }
    }

    /// The scope `name` names, if any.
    pub fn parse(name: &str) -> Option<BudgetScope> {
        Self::ALL.into_iter().find(|scope| scope.as_str() == name)
    }
}

/// How many calls a budget allows (ruling 3 on #211: one entry, one limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetLimit {
    /// At most `n` calls in all (`max_calls`; `run` budgets only).
    MaxCalls(u64),
    /// At most `calls` calls in a fixed window of `seconds`, which starts at
    /// the first counted call (`per`; `user` and `tool` budgets only).
    Per {
        /// The calls a window allows.
        calls: u64,
        /// The window's length.
        seconds: u64,
    },
}

impl BudgetLimit {
    /// The calls it allows (in all, or per window).
    pub fn calls(self) -> u64 {
        match self {
            BudgetLimit::MaxCalls(n) | BudgetLimit::Per { calls: n, .. } => n,
        }
    }

    /// The window's length in seconds, for a rate.
    pub fn window_seconds(self) -> Option<u64> {
        match self {
            BudgetLimit::MaxCalls(_) => None,
            BudgetLimit::Per { seconds, .. } => Some(seconds),
        }
    }
}

impl fmt::Display for BudgetLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BudgetLimit::MaxCalls(n) => write!(f, "{n} calls"),
            BudgetLimit::Per { calls, seconds } => {
                let unit = UNITS
                    .iter()
                    .rev()
                    .find(|(_, length)| *length == *seconds)
                    .map_or("s", |(name, _)| name);
                write!(f, "{calls}/{unit}")
            }
        }
    }
}

/// The units of a rate, with their length in seconds.
const UNITS: [(&str, u64); 4] = [("s", 1), ("min", 60), ("h", 3_600), ("d", 86_400)];

/// Parses a rate, `"<N>/<unit>"`: N from 1 to [`MAX_CALLS`], the unit `s`,
/// `min`, `h` or `d`, with no spaces or signs (ruling 4 on #211). Returns
/// the calls and the window's length in seconds.
pub fn parse_rate(text: &str) -> Result<(u64, u64), String> {
    let explain = || {
        format!(
            "`{text}` is not a rate: write `<N>/<unit>`, N from 1 to {MAX_CALLS} and the unit \
             `s`, `min`, `h` or `d`, such as `10/min`"
        )
    };
    let (count, unit) = text.split_once('/').ok_or_else(explain)?;
    // Digits only, with no leading zero (#260, finding 4), so each rate has
    // one spelling.
    if count.is_empty()
        || !count.bytes().all(|b| b.is_ascii_digit())
        || count.starts_with('0')
        || count.len() > 7
    {
        return Err(explain());
    }
    let calls: u64 = count.parse().map_err(|_| explain())?;
    if !(1..=MAX_CALLS).contains(&calls) {
        return Err(explain());
    }
    let seconds = UNITS
        .iter()
        .find(|(name, _)| *name == unit)
        .map(|(_, seconds)| *seconds)
        .ok_or_else(explain)?;
    Ok((calls, seconds))
}

/// One `[[budget]]` entry.
#[derive(Debug, Clone)]
pub struct Budget {
    id: String,
    scope: BudgetScope,
    tools: Vec<String>,
    patterns: Vec<ToolPattern>,
    limit: BudgetLimit,
}

impl Budget {
    /// A budget, checked: a valid id, valid tool patterns (none means every
    /// tool), and a limit of its scope's shape: `max_calls` for `run`, a
    /// rate for `user` and `tool` (rulings 2 and 3 on #211).
    pub fn new(
        id: impl Into<String>,
        scope: BudgetScope,
        tools: impl IntoIterator<Item = impl Into<String>>,
        limit: BudgetLimit,
    ) -> Result<Budget, String> {
        let id = id.into();
        if id.is_empty() {
            return Err("the budget id is empty".into());
        }
        let tools: Vec<String> = tools.into_iter().map(Into::into).collect();
        let patterns = tools
            .iter()
            .map(|pattern| ToolPattern::parse(pattern))
            .collect::<Result<Vec<_>, _>>()?;
        match (scope, limit) {
            (BudgetScope::Run, BudgetLimit::MaxCalls(n))
            | (_, BudgetLimit::Per { calls: n, .. })
                if !(1..=MAX_CALLS).contains(&n) =>
            {
                return Err(format!("a budget allows 1 to {MAX_CALLS} calls, not {n}"));
            }
            (BudgetScope::Run, BudgetLimit::MaxCalls(_))
            | (BudgetScope::User | BudgetScope::Tool, BudgetLimit::Per { .. }) => {}
            (BudgetScope::Run, BudgetLimit::Per { .. }) => {
                return Err("a `run` budget takes `max_calls`, not `per`".into());
            }
            (BudgetScope::User | BudgetScope::Tool, BudgetLimit::MaxCalls(_)) => {
                return Err(format!(
                    "a `{}` budget takes `per`, not `max_calls`",
                    scope.as_str()
                ));
            }
        }
        Ok(Budget {
            id,
            scope,
            tools,
            patterns,
            limit,
        })
    }

    /// The budget's id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// What one of its counters counts.
    pub fn scope(&self) -> BudgetScope {
        self.scope
    }

    /// Its tool patterns, as written.
    pub fn tools(&self) -> &[String] {
        &self.tools
    }

    /// How many calls it allows.
    pub fn limit(&self) -> BudgetLimit {
        self.limit
    }

    /// Whether it counts calls to `tool`.
    pub fn applies_to(&self, tool: &str) -> bool {
        self.patterns.is_empty() || self.patterns.iter().any(|p| p.matches(tool))
    }

    /// The counter a call to `tool` in run `run_id` by `user` takes from:
    /// the budget's id and its scope's key, which a host's store keys its
    /// counters by.
    pub fn counter(&self, run_id: &str, user: &str, tool: &str) -> String {
        let key = match self.scope {
            BudgetScope::Run => run_id,
            BudgetScope::User => user,
            BudgetScope::Tool => tool,
        };
        format!("{}\u{0}{}\u{0}{key}", self.id, self.scope.as_str())
    }

    /// The canonical form, for the policy hash.
    pub(crate) fn canonical(&self) -> serde_json::Value {
        let mut tools = self.tools.clone();
        tools.sort();
        tools.dedup();
        let (max_calls, per) = match self.limit {
            BudgetLimit::MaxCalls(n) => (Some(n), None),
            BudgetLimit::Per { .. } => (None, Some(self.limit.to_string())),
        };
        serde_json::json!({
            "id": self.id,
            "scope": self.scope.as_str(),
            "tools": tools,
            "max_calls": max_calls,
            "per": per,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gat_007_a_rate_is_n_over_a_unit() {
        assert_eq!(parse_rate("10/min"), Ok((10, 60)));
        assert_eq!(parse_rate("1/s"), Ok((1, 1)));
        assert_eq!(parse_rate("3/h"), Ok((3, 3_600)));
        assert_eq!(parse_rate("1000000/d"), Ok((1_000_000, 86_400)));
        for bad in [
            "0/min",
            "1000001/s",
            "10/week",
            "10 per min",
            "/min",
            "10/",
            "-1/s",
            "+1/s",
            " 1/s",
            "1/ s",
            "1/M",
            "01/min/x",
            "99999999/s",
            // #260, finding 4: a count never starts with 0.
            "010/s",
            "0000010/s",
            "",
        ] {
            assert!(parse_rate(bad).is_err(), "{bad} parsed");
        }
    }

    #[test]
    fn gat_007_a_budgets_shape_follows_its_scope() {
        let rate = BudgetLimit::Per {
            calls: 5,
            seconds: 60,
        };
        assert!(Budget::new("a", BudgetScope::Run, ["svc.*"], BudgetLimit::MaxCalls(10)).is_ok());
        assert!(Budget::new("a", BudgetScope::User, ["svc.*"], rate).is_ok());
        assert!(Budget::new("a", BudgetScope::Tool, ["svc.*"], rate).is_ok());
        assert!(Budget::new("a", BudgetScope::Run, ["svc.*"], rate).is_err());
        assert!(Budget::new("a", BudgetScope::User, ["svc.*"], BudgetLimit::MaxCalls(5)).is_err());
        assert!(Budget::new("a", BudgetScope::Run, ["svc.*"], BudgetLimit::MaxCalls(0)).is_err());
        assert!(Budget::new("", BudgetScope::Run, ["svc.*"], BudgetLimit::MaxCalls(1)).is_err());
        assert!(
            Budget::new(
                "a",
                BudgetScope::Run,
                ["bad pattern"],
                BudgetLimit::MaxCalls(1)
            )
            .is_err()
        );
    }

    #[test]
    fn gat_007_counters_follow_the_scope() {
        let rate = BudgetLimit::Per {
            calls: 1,
            seconds: 60,
        };
        let run = Budget::new("r", BudgetScope::Run, ["svc.*"], BudgetLimit::MaxCalls(2)).unwrap();
        let user = Budget::new("u", BudgetScope::User, ["svc.*"], rate).unwrap();
        let tool = Budget::new("t", BudgetScope::Tool, ["svc.*"], rate).unwrap();
        // A run and a user budget share one counter across tools.
        assert_eq!(
            run.counter("r1", "local", "svc.a"),
            run.counter("r1", "local", "svc.b")
        );
        assert_ne!(
            run.counter("r1", "local", "svc.a"),
            run.counter("r2", "local", "svc.a")
        );
        assert_eq!(
            user.counter("r1", "local", "svc.a"),
            user.counter("r2", "local", "svc.b")
        );
        // A tool budget keeps one per tool, across runs.
        assert_ne!(
            tool.counter("r1", "local", "svc.a"),
            tool.counter("r1", "local", "svc.b")
        );
        assert_eq!(
            tool.counter("r1", "local", "svc.a"),
            tool.counter("r2", "local", "svc.a")
        );
        assert!(run.applies_to("svc.x") && !run.applies_to("other.x"));
    }
}
