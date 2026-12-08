use std::collections::BTreeSet;

use clang::{Entity, EntityKind, EntityVisitResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FunctionMetrics {
    pub complexity: u32,
    pub callees: BTreeSet<String>,
    pub direct_sinks: u32,
}

pub(crate) const DIRECT_SINKS: &[&str] = &[
    "memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat", "sprintf", "snprintf",
    "vsprintf", "sscanf", "gets", "realloc", "malloc", "calloc", "free", "alloca", "bcopy",
];

pub(crate) fn measure_details(entity: &Entity<'_>) -> FunctionMetrics {
    let mut metrics = FunctionMetrics {
        complexity: 0,
        callees: BTreeSet::new(),
        direct_sinks: 0,
    };
    walk(entity, &mut metrics, 0);
    metrics.complexity = metrics.complexity.min(100);
    metrics
}

fn walk(entity: &Entity<'_>, metrics: &mut FunctionMetrics, depth: u32) {
    if depth > 24 {
        return;
    }
    entity.visit_children(|child, _| {
        let kind = child.get_kind();
        metrics.complexity = metrics.complexity.saturating_add(weight(kind));
        if kind == EntityKind::CallExpr
            && let Some(name) = child
                .get_reference()
                .and_then(|reference| reference.get_name())
        {
            if DIRECT_SINKS.contains(&name.as_str()) {
                metrics.direct_sinks = metrics.direct_sinks.saturating_add(1);
            }
            metrics.callees.insert(name);
        }
        walk(&child, metrics, depth + 1);
        EntityVisitResult::Continue
    });
}

fn weight(kind: EntityKind) -> u32 {
    match kind {
        EntityKind::CallExpr | EntityKind::CaseStmt => 2,
        EntityKind::IfStmt | EntityKind::SwitchStmt => 4,
        EntityKind::ForStmt | EntityKind::WhileStmt | EntityKind::DoStmt => 5,
        EntityKind::BinaryOperator | EntityKind::ReturnStmt => 1,
        _ => 0,
    }
}
