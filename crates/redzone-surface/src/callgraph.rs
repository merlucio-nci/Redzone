use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraph {
    pub edges: BTreeMap<String, BTreeSet<String>>,

    pub local_complexity: BTreeMap<String, u32>,

    pub local_sinks: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TransitiveMetrics {
    pub reachable_functions: usize,

    pub transitive_complexity: f64,

    pub reachable_sinks: u32,

    pub max_depth: usize,
}

impl CallGraph {
    #[must_use]
    pub fn transitive_metrics(&self, entry: &str, max_depth: usize) -> TransitiveMetrics {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::from([(entry.to_owned(), 0_usize)]);
        let mut transitive_complexity = 0.0_f64;
        let mut reachable_sinks = 0_u32;
        let mut deepest = 0_usize;
        while let Some((name, depth)) = queue.pop_front() {
            if !visited.insert(name.clone()) {
                continue;
            }
            deepest = deepest.max(depth);
            let local = self.local_complexity.get(&name).copied().unwrap_or(0);
            transitive_complexity += f64::from(local)
                / (1.0 + 0.35 * f64::from(u32::try_from(depth).unwrap_or(u32::MAX)));
            reachable_sinks =
                reachable_sinks.saturating_add(self.local_sinks.get(&name).copied().unwrap_or(0));
            if depth >= max_depth {
                continue;
            }
            if let Some(callees) = self.edges.get(&name) {
                for callee in callees {
                    if !visited.contains(callee) {
                        queue.push_back((callee.clone(), depth + 1));
                    }
                }
            }
        }
        TransitiveMetrics {
            reachable_functions: visited.len(),
            transitive_complexity,
            reachable_sinks,
            max_depth: deepest,
        }
    }

    #[must_use]
    pub fn shortest_path(&self, from: &str, to: &str, max_depth: usize) -> Option<Vec<String>> {
        if from == to {
            return Some(vec![from.to_owned()]);
        }
        let mut parents: BTreeMap<String, String> = BTreeMap::new();
        let mut visited = BTreeSet::from([from.to_owned()]);
        let mut queue = VecDeque::from([(from.to_owned(), 0_usize)]);
        while let Some((name, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            let Some(callees) = self.edges.get(&name) else {
                continue;
            };
            for callee in callees {
                if !visited.insert(callee.clone()) {
                    continue;
                }
                parents.insert(callee.clone(), name.clone());
                if callee == to {
                    let mut path = vec![to.to_owned()];
                    let mut current = to;
                    while let Some(parent) = parents.get(current) {
                        path.push(parent.clone());
                        current = parent;
                        if current == from {
                            break;
                        }
                    }
                    path.reverse();
                    return Some(path);
                }
                queue.push_back((callee.clone(), depth + 1));
            }
        }
        None
    }

    #[must_use]
    pub fn callers_reaching(
        &self,
        targets: &BTreeSet<String>,
        max_depth: usize,
    ) -> BTreeSet<String> {
        let mut reverse: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (caller, callees) in &self.edges {
            for callee in callees {
                reverse.entry(callee.as_str()).or_default().insert(caller);
            }
        }
        let mut visited = BTreeSet::new();
        let mut queue: VecDeque<(String, usize)> =
            targets.iter().map(|target| (target.clone(), 0)).collect();
        while let Some((name, depth)) = queue.pop_front() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if depth >= max_depth {
                continue;
            }
            if let Some(callers) = reverse.get(name.as_str()) {
                for caller in callers {
                    if !visited.contains(*caller) {
                        queue.push_back(((*caller).to_owned(), depth + 1));
                    }
                }
            }
        }
        visited
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph() -> CallGraph {
        let mut edges = BTreeMap::new();
        edges.insert(
            "parse_doc".to_owned(),
            BTreeSet::from(["decode".to_owned(), "read".to_owned()]),
        );
        edges.insert(
            "decode".to_owned(),
            BTreeSet::from(["memcpy_helper".to_owned()]),
        );
        edges.insert("read".to_owned(), BTreeSet::new());
        edges.insert("memcpy_helper".to_owned(), BTreeSet::new());
        edges.insert("format_helper".to_owned(), BTreeSet::new());
        let mut complexity = BTreeMap::new();
        for (name, value) in [
            ("parse_doc", 2),
            ("decode", 20),
            ("read", 5),
            ("memcpy_helper", 1),
            ("format_helper", 30),
        ] {
            complexity.insert(name.to_owned(), value);
        }
        let mut sinks = BTreeMap::new();
        sinks.insert("memcpy_helper".to_owned(), 2);
        sinks.insert("decode".to_owned(), 1);
        CallGraph {
            edges,
            local_complexity: complexity,
            local_sinks: sinks,
        }
    }

    #[test]
    fn transitive_metrics_follow_depth_weighted_edges() {
        let metrics = graph().transitive_metrics("parse_doc", 8);
        assert_eq!(metrics.reachable_functions, 4);
        assert_eq!(metrics.reachable_sinks, 3);
        assert!(metrics.transitive_complexity > 20.0);
        assert_eq!(metrics.max_depth, 2);
    }

    #[test]
    fn shortest_path_is_deterministic() {
        let path = graph()
            .shortest_path("parse_doc", "memcpy_helper", 8)
            .unwrap();
        assert_eq!(path, vec!["parse_doc", "decode", "memcpy_helper"]);
        assert!(
            graph()
                .shortest_path("format_helper", "decode", 8)
                .is_none()
        );
    }

    #[test]
    fn callers_reaching_finds_transitive_wrappers() {
        let targets = BTreeSet::from(["memcpy_helper".to_owned()]);
        let callers = graph().callers_reaching(&targets, 8);
        assert!(callers.contains("decode"));
        assert!(callers.contains("parse_doc"));
        assert!(!callers.contains("format_helper"));
    }
}
