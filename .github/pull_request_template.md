<!-- SPDX-License-Identifier: Apache-2.0 -->

## Change

The problem and resulting behavior. Issue:

## Design

Affected responsibilities, dependencies and interfaces.

## Validation

Commands run, results and evidence. Distinguish host checks from guest execution.

## Review

- [ ] Cohesive modules (`<= 1,500` LOC per new/refactored Rust file), minimal visibility and explicitly owned state.
- [ ] Unsafe boundaries and `ADR-0002` permissions reviewed where applicable.
- [ ] Live QEMU/VNC visual verification performed for UI/guest changes.
- [ ] Licenses/provenance of added components recorded.
- [ ] Limits and pending tests stated.
