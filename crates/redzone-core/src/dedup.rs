use std::collections::BTreeMap;

use crate::model::{Crash, CrashId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupKey {
    StackHash(String),

    Unkeyed(CrashId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashGroup<'a> {
    pub key: GroupKey,

    pub crashes: Vec<&'a Crash>,
}

impl CrashGroup<'_> {
    #[must_use]
    pub fn len(&self) -> usize {
        self.crashes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.crashes.is_empty()
    }

    #[must_use]
    pub fn stack_hash(&self) -> Option<&str> {
        match &self.key {
            GroupKey::StackHash(hash) => Some(hash),
            GroupKey::Unkeyed(_) => None,
        }
    }

    #[must_use]
    pub fn is_unkeyed(&self) -> bool {
        matches!(self.key, GroupKey::Unkeyed(_))
    }

    #[must_use]
    pub fn representative(&self) -> Option<&Crash> {
        self.crashes.first().copied()
    }
}

#[must_use]
pub fn group_crashes(crashes: &[Crash]) -> Vec<CrashGroup<'_>> {
    let mut keyed: BTreeMap<String, Vec<&Crash>> = BTreeMap::new();
    let mut unkeyed = Vec::new();

    for crash in crashes {
        match &crash.stack_hash {
            Some(hash) => keyed.entry(hash.clone()).or_default().push(crash),
            None => unkeyed.push(CrashGroup {
                key: GroupKey::Unkeyed(crash.id),
                crashes: vec![crash],
            }),
        }
    }

    let mut groups: Vec<_> = keyed
        .into_iter()
        .map(|(hash, crashes)| CrashGroup {
            key: GroupKey::StackHash(hash),
            crashes,
        })
        .collect();
    groups.extend(unkeyed);
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crash(id: CrashId, hash: Option<&str>) -> Crash {
        Crash {
            id,
            campaign_id: 1,
            input: vec![0x41],
            sanitizer_report: String::new(),
            stack_hash: hash.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn same_hash_is_one_group() {
        let crashes = vec![crash(1, Some("abc")), crash(2, Some("abc"))];
        let groups = group_crashes(&crashes);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
        assert_eq!(groups[0].stack_hash(), Some("abc"));
        assert!(!groups[0].is_unkeyed());
    }

    #[test]
    fn unkeyed_crashes_are_never_merged() {
        let crashes = vec![crash(1, None), crash(2, None), crash(3, Some("abc"))];
        let groups = group_crashes(&crashes);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].stack_hash(), Some("abc"));
        assert!(groups[1].is_unkeyed());
        assert!(groups[2].is_unkeyed());
        assert_eq!(groups[1].len(), 1);
        assert_eq!(groups[2].len(), 1);
        assert_eq!(groups[1].key, GroupKey::Unkeyed(1));
        assert_eq!(groups[2].key, GroupKey::Unkeyed(2));
    }

    #[test]
    fn representative_is_the_first_crash() {
        let crashes = vec![crash(7, Some("abc")), crash(8, Some("abc"))];
        let groups = group_crashes(&crashes);
        assert_eq!(groups[0].representative().map(|crash| crash.id), Some(7));
    }

    #[test]
    fn empty_input_produces_no_groups() {
        assert!(group_crashes(&[]).is_empty());
    }
}
