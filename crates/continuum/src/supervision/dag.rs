// SPDX-License-Identifier: Apache-2.0
//! Declarative Service Supervision DAG (`#279`):
//! fail-closed cycle rejection, deterministic topological startup/shutdown ordering,
//! and transitive dependent resolution for rebind and unaffected-client proofs.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use super::{ServiceSpec, SupervisionError};

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitColor {
    Unvisited,
    Visiting,
    Visited,
}

/// Validated, acyclic service supervision dependency graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDag {
    specs: BTreeMap<String, ServiceSpec>,
    dependents: BTreeMap<String, Vec<String>>,
    startup_order: Vec<String>,
}

impl ServiceDag {
    /// Builds and validates a declarative [`ServiceDag`], rejecting duplicates, unknown
    /// dependencies, self-dependencies, invalid bounds, and dependency cycles fail-closed.
    pub fn build(raw_specs: Vec<ServiceSpec>) -> Result<Self, SupervisionError> {
        let mut specs = BTreeMap::new();
        for spec in raw_specs {
            spec.validate()?;
            if specs.contains_key(&spec.name) {
                return Err(SupervisionError::DuplicateService { name: spec.name });
            }
            specs.insert(spec.name.clone(), spec);
        }

        let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in specs.keys() {
            dependents.insert(name.clone(), Vec::new());
        }

        for (service, spec) in &specs {
            let mut seen_deps = BTreeSet::new();
            for dep in &spec.dependencies {
                if dep == service {
                    return Err(SupervisionError::SelfDependency {
                        service: service.clone(),
                    });
                }
                if !specs.contains_key(dep) {
                    return Err(SupervisionError::UnknownDependency {
                        service: service.clone(),
                        dependency: dep.clone(),
                    });
                }
                if seen_deps.insert(dep.as_str()) {
                    dependents
                        .get_mut(dep)
                        .expect("validated dep exists")
                        .push(service.clone());
                }
            }
        }
        for list in dependents.values_mut() {
            list.sort();
        }

        // Deterministic 3-color DFS detects cycles and produces dependency-first order.
        let mut color: BTreeMap<String, VisitColor> = specs
            .keys()
            .map(|k| (k.clone(), VisitColor::Unvisited))
            .collect();
        let mut stack: Vec<String> = Vec::new();
        let mut startup_order: Vec<String> = Vec::with_capacity(specs.len());

        let names: Vec<String> = specs.keys().cloned().collect();
        for name in names {
            if color.get(&name).copied() == Some(VisitColor::Unvisited) {
                dfs_visit(&name, &specs, &mut color, &mut stack, &mut startup_order)?;
            }
        }

        Ok(Self {
            specs,
            dependents,
            startup_order,
        })
    }

    /// Deterministic topological startup order (every dependency appears before its dependents).
    pub fn startup_order(&self) -> &[String] {
        &self.startup_order
    }

    /// Deterministic reverse-topological shutdown order (dependents stop before dependencies).
    pub fn shutdown_order(&self) -> Vec<String> {
        let mut order = self.startup_order.clone();
        order.reverse();
        order
    }

    /// Returns the declarative specification for `name`, if present.
    pub fn spec(&self, name: &str) -> Option<&ServiceSpec> {
        self.specs.get(name)
    }

    /// Iterates over all service specifications in deterministic name order.
    pub fn specs(&self) -> impl Iterator<Item = &ServiceSpec> {
        self.specs.values()
    }

    /// Number of services registered in the DAG.
    pub fn len(&self) -> usize {
        self.specs.len()
    }

    /// Returns `true` when the DAG contains no services.
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    /// Returns direct dependents of `service` in sorted name order.
    pub fn direct_dependents(&self, service: &str) -> Vec<String> {
        self.dependents.get(service).cloned().unwrap_or_default()
    }

    /// Returns all transitive dependents of `service` in topological startup order.
    pub fn transitive_dependents(&self, service: &str) -> Vec<String> {
        let mut reachable = BTreeSet::new();
        let mut queue = Vec::new();
        if let Some(direct) = self.dependents.get(service) {
            for dep in direct {
                if reachable.insert(dep.clone()) {
                    queue.push(dep.clone());
                }
            }
        }
        let mut cursor = 0;
        while cursor < queue.len() {
            let current = queue[cursor].clone();
            cursor += 1;
            if let Some(next_deps) = self.dependents.get(&current) {
                for dep in next_deps {
                    if reachable.insert(dep.clone()) {
                        queue.push(dep.clone());
                    }
                }
            }
        }
        self.startup_order
            .iter()
            .filter(|name| reachable.contains(*name))
            .cloned()
            .collect()
    }

    /// Returns `true` if `service == ancestor` or `service` transitively depends on `ancestor`.
    pub fn depends_on(&self, service: &str, ancestor: &str) -> bool {
        if service == ancestor {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut stack = Vec::new();
        if let Some(spec) = self.specs.get(service) {
            for dep in &spec.dependencies {
                if visited.insert(dep.as_str()) {
                    stack.push(dep.as_str());
                }
            }
        }
        while let Some(current) = stack.pop() {
            if current == ancestor {
                return true;
            }
            if let Some(spec) = self.specs.get(current) {
                for dep in &spec.dependencies {
                    if visited.insert(dep.as_str()) {
                        stack.push(dep.as_str());
                    }
                }
            }
        }
        false
    }

    /// Returns `true` when a client relying only on `client_dependencies` has no dependency path
    /// to `faulted_service` and therefore must remain unaffected during `faulted_service` recovery.
    pub fn is_unaffected_by(&self, client_dependencies: &[String], faulted_service: &str) -> bool {
        client_dependencies
            .iter()
            .all(|dep| !self.depends_on(dep, faulted_service))
    }
}

fn dfs_visit(
    node: &str,
    specs: &BTreeMap<String, ServiceSpec>,
    color: &mut BTreeMap<String, VisitColor>,
    stack: &mut Vec<String>,
    startup_order: &mut Vec<String>,
) -> Result<(), SupervisionError> {
    color.insert(String::from(node), VisitColor::Visiting);
    stack.push(String::from(node));

    let mut deps = specs
        .get(node)
        .expect("node exists in DAG")
        .dependencies
        .clone();
    deps.sort();
    deps.dedup();

    for dep in deps {
        match color.get(&dep).copied().unwrap_or(VisitColor::Unvisited) {
            VisitColor::Visiting => {
                let start = stack.iter().position(|n| n == &dep).unwrap_or(0);
                let mut cycle: Vec<String> = stack[start..].to_vec();
                cycle.push(dep);
                return Err(SupervisionError::CyclicDependency { cycle });
            }
            VisitColor::Unvisited => {
                dfs_visit(&dep, specs, color, stack, startup_order)?;
            }
            VisitColor::Visited => {}
        }
    }

    stack.pop();
    color.insert(String::from(node), VisitColor::Visited);
    startup_order.push(String::from(node));
    Ok(())
}
