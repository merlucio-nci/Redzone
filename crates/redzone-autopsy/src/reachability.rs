use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AutopsyError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityEvidence {
    pub entry_point: String,

    pub path: Vec<String>,

    pub depth: usize,

    pub public_paths_found: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SurfaceJson {
    #[serde(default)]
    pub call_graph: CallGraphJson,

    #[serde(default)]
    pub public_functions: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CallGraphJson {
    #[serde(default)]
    pub edges: BTreeMap<String, BTreeSet<String>>,
}

pub fn load_surface(path: &Path) -> Result<SurfaceJson, AutopsyError> {
    let text = fs::read_to_string(path)
        .map_err(|source| AutopsyError::io("read surface report", path, source))?;
    serde_json::from_str(&text).map_err(|error| AutopsyError::Tool {
        tool: "surface".to_owned(),
        reason: format!("could not parse `{}`: {error}", path.display()),
    })
}

#[must_use]
pub fn reachability_for(
    surface: &SurfaceJson,
    crash_function: &str,
) -> Option<ReachabilityEvidence> {
    let mut paths: Vec<Vec<String>> = Vec::new();
    if surface
        .public_functions
        .iter()
        .any(|entry| entry == crash_function)
    {
        paths.push(vec![crash_function.to_owned()]);
    }
    for entry in &surface.public_functions {
        if entry == crash_function {
            continue;
        }
        if let Some(path) = shortest_path(&surface.call_graph.edges, entry, crash_function, 8) {
            paths.push(path);
        }
    }
    paths.sort_by(|left, right| {
        left.len()
            .cmp(&right.len())
            .then_with(|| left.first().cmp(&right.first()))
    });
    paths.dedup();
    let public_paths_found = paths.len();
    paths.truncate(3);
    let path = paths.first()?.clone();
    Some(ReachabilityEvidence {
        entry_point: path.first()?.clone(),
        depth: path.len().saturating_sub(1),
        path,
        public_paths_found,
    })
}

fn shortest_path(
    edges: &BTreeMap<String, BTreeSet<String>>,
    from: &str,
    to: &str,
    max_depth: usize,
) -> Option<Vec<String>> {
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
        let Some(callees) = edges.get(&name) else {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn surface() -> SurfaceJson {
        let mut edges = BTreeMap::new();
        edges.insert(
            "xmlReadMemory".to_owned(),
            BTreeSet::from(["xmlParse".to_owned()]),
        );
        edges.insert(
            "xmlParse".to_owned(),
            BTreeSet::from(["copy_node".to_owned()]),
        );
        SurfaceJson {
            call_graph: CallGraphJson { edges },
            public_functions: vec!["xmlReadMemory".to_owned()],
        }
    }

    #[test]
    fn finds_the_shortest_public_path() {
        let evidence = reachability_for(&surface(), "copy_node").unwrap();
        assert_eq!(evidence.entry_point, "xmlReadMemory");
        assert_eq!(
            evidence.path,
            vec!["xmlReadMemory", "xmlParse", "copy_node"]
        );
        assert_eq!(evidence.depth, 2);
        assert_eq!(evidence.public_paths_found, 1);
    }

    #[test]
    fn missing_paths_are_none() {
        assert!(reachability_for(&surface(), "not_reached").is_none());
    }
}
