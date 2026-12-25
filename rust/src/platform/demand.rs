// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

use meow_common::{ProcessLookupMode, Rule, RuleType, TunnelMode};
use meow_config::rule_provider::rules_generation;
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use std::sync::{Arc, Weak};

type Rules = Vec<Box<dyn Rule>>;
struct Demand {
    rules: Weak<Rules>,
    generation: meow_common::atomic::Uint,
    needed: bool,
}

static RULES: RwLock<Option<Demand>> = RwLock::new(None);

pub(super) fn needed(tunnel: &Tunnel) -> bool {
    match tunnel.process_lookup_mode() {
        ProcessLookupMode::Off => return false,
        ProcessLookupMode::Always => return true,
        ProcessLookupMode::Strict => {}
    }
    let inner = tunnel.inner();
    if !matches!(*inner.mode.read(), TunnelMode::Rule) {
        return false;
    }
    let rules = Arc::clone(&inner.route.read().rules);
    // Route replacement changes the Arc. An in-place provider refresh can also
    // change demand inside a logical rule without replacing that Arc.
    let generation = rules_generation();
    if let Some(plan) = &*RULES.read() {
        if plan.generation == generation && plan.rules.as_ptr() == Arc::as_ptr(&rules) {
            return plan.needed;
        }
    }
    let needed = rules.iter().any(|rule| {
        !rule.never_matches() && (rule.rule_type() == RuleType::Uid || rule.should_find_process())
    });
    *RULES.write() = Some(Demand {
        rules: Arc::downgrade(&rules),
        generation,
        needed,
    });
    needed
}
