// SPDX-License-Identifier: Apache-2.0
//! Integration test suite for `apps/context-srv`:
//! - `#353` 2PC Revision-Aware Causal Journal (`journal_tests`)
//! - `#252` Context Engine & `#294` Semantic Relation Graph (`context_graph_tests`)
//! - `M112` Live `BrokerEngine` dynamic RBus forwarding (`rbus_live_tests`)

#[path = "journal_and_graph/context_graph_tests.rs"]
mod context_graph_tests;
#[path = "journal_and_graph/journal_tests.rs"]
mod journal_tests;
#[path = "journal_and_graph/rbus_live_tests.rs"]
mod rbus_live_tests;
#[path = "journal_and_graph/support.rs"]
mod support;
