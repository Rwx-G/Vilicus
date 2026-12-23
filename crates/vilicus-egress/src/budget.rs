//! Per-host budgets shared by every caller (spine AD-16, PRD FR-105).
//!
//! The proxy sees tunnels, not requests: what a client sends inside a CONNECT tunnel is
//! encrypted end to end, so a budget here counts tunnels opened per sliding window, per
//! hostname whatever the port. Every host has a budget: its own line or the default one. Part of
//! each budget is reserved for the Core and the backup caller, so plugins and AI processes
//! cannot exhaust it for them. The budget is taken after the address check, so a refused tunnel
//! costs nothing.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use crate::rules::{BudgetLimit, Rules};

/// The tunnels opened to each host. They outlive the rules: new ones do not give a host a fresh window.
#[derive(Debug, Default)]
pub(crate) struct Budgets {
    opened: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Budgets {
    /// Takes one tunnel from `host`'s budget under `rules` at `now`; true when allowed. A caller that is
    /// not Core-side may not use the reserve.
    pub(crate) fn try_take(
        &self,
        rules: &Rules,
        host: &str,
        core_side: bool,
        now: Instant,
    ) -> bool {
        let limit: BudgetLimit = rules.budget(host);
        // A poisoned lock only means another task panicked mid-update; the counters stay usable.
        let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        let times = opened.entry(host.to_owned()).or_default();
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= limit.window)
        {
            times.pop_front();
        }
        let ceiling = if core_side {
            limit.tunnels
        } else {
            limit.tunnels - limit.reserve
        };
        if times.len() >= ceiling {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use vilicus_proto::egress::{EgressRules, HostBudget, TunnelBudget};

    use super::*;

    fn rules() -> Rules {
        let budget = |tunnels| TunnelBudget {
            tunnels,
            window_seconds: 60,
            reserve: 1,
        };
        Rules::check(&EgressRules {
            budgets: vec![HostBudget {
                host: "Budget.test".to_owned(),
                budget: budget(3),
            }],
            default_budget: Some(budget(2)),
            ..EgressRules::default()
        })
        .expect("rules")
    }

    #[test]
    fn plugins_stop_at_the_reserve_and_the_core_uses_it() {
        let (budgets, rules, start) = (Budgets::default(), rules(), Instant::now());
        let take = |core_side| budgets.try_take(&rules, "budget.test", core_side, start);
        assert!(take(false));
        assert!(take(false));
        assert!(!take(false));
        assert!(take(true));
        assert!(!take(true));
    }

    #[test]
    fn the_window_slides() {
        let (budgets, rules, start) = (Budgets::default(), rules(), Instant::now());
        let take = |second| {
            let now = start + Duration::from_secs(second);
            budgets.try_take(&rules, "budget.test", false, now)
        };
        assert!(take(0));
        assert!(take(30));
        assert!(!take(59));
        // Only the first tunnel has left the window: one slot, not a fresh window of two.
        assert!(take(60));
        assert!(!take(61));
    }

    #[test]
    fn unlisted_hosts_take_the_default_budget_each() {
        let (budgets, rules, start) = (Budgets::default(), rules(), Instant::now());
        let take = |host, core_side| budgets.try_take(&rules, host, core_side, start);
        assert!(take("a.test", false));
        assert!(!take("a.test", false));
        assert!(take("b.test", false));
        assert!(take("a.test", true));
    }
}
