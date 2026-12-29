// SPDX-License-Identifier: Apache-2.0
//! Real `RusticFs<MemoryBlockDevice>` acceptance tests for Wave 5 / M136 Part 1:
//! - `#292` (`ADR-0011`): User-Owned Shared Record Store (`rustic-data-ownership-v1`)
//! - `#293`: Inert Typed Live Components & Subscription Bus (`rustic-live-components-v1`)
//! - `#298` & `#291`: Declarative Personal App Recipes (`rustic-recipes-v1`) & Offline Rehearsal
//!   Planner vertical slice.

#![forbid(unsafe_code)]

mod data_ownership_and_recipes {
    mod fixtures;
    mod live_components_tests;
    mod recipes_tests;
    mod records_crud_tests;
    mod records_migration_export_tests;
}
