// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

use meow_common::{ProcessLookupMode, Rule, RuleType, TunnelMode};
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use std::sync::{Arc, Weak};

type Rules = Vec<Box<dyn Rule>>;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Demand {
    None,
    Uid,
    Process,
}
static RULES: RwLock<Option<(Weak<Rules>, Demand)>> = RwLock::new(None);

pub(super) fn needed(tunnel: &Tunnel) -> Demand {
    match tunnel.process_lookup_mode() {
        ProcessLookupMode::Off => return Demand::None,
        ProcessLookupMode::Always => return Demand::Process,
        ProcessLookupMode::Strict => {}
    }
    let inner = tunnel.inner();
    if !matches!(*inner.mode.read(), TunnelMode::Rule) {
        return Demand::None;
    }
    let rules = Arc::clone(&inner.route.read().rules);
    if let Some((previous, needed)) = &*RULES.read() {
        if previous
            .upgrade()
            .is_some_and(|previous| Arc::ptr_eq(&previous, &rules))
        {
            return *needed;
        }
    }
    // Providers and compound rules may change their process requirements
    // without replacing the route. Conservatively enrich those flows.
    let needed = rules
        .iter()
        .map(|rule| match rule.rule_type() {
            RuleType::Uid => Demand::Uid,
            RuleType::RuleSet
            | RuleType::And
            | RuleType::Or
            | RuleType::Not
            | RuleType::SubRule => Demand::Process,
            _ if rule.should_find_process() => Demand::Process,
            _ => Demand::None,
        })
        .max()
        .unwrap_or(Demand::None);
    *RULES.write() = Some((Arc::downgrade(&rules), needed));
    needed
}
