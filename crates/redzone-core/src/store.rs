use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::error::CoreError;
use crate::hash::stack_hash;
use crate::model::{Campaign, CampaignId, CampaignStatus, Crash, CrashId, TreeProvenance};
use crate::report::SanitizerReport;

pub struct Store {
    connection: Connection,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let connection = Connection::open(path)?;
        Self::from_connection(connection)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let connection = Connection::open_in_memory()?;
        Self::from_connection(connection)
    }

    fn from_connection(connection: Connection) -> Result<Self, CoreError> {
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let store = Self { connection };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), CoreError> {
        self.connection.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS campaigns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                tree_provenance TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );

            CREATE TABLE IF NOT EXISTS crashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
                input BLOB NOT NULL,
                sanitizer_report TEXT NOT NULL,
                stack_hash TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            );

            CREATE INDEX IF NOT EXISTS crashes_campaign_idx ON crashes(campaign_id);
            CREATE INDEX IF NOT EXISTS crashes_stack_hash_idx ON crashes(campaign_id, stack_hash);

            PRAGMA user_version = 1;
            ",
        )?;
        Ok(())
    }

    pub fn create_campaign(
        &self,
        target: &str,
        tree_provenance: TreeProvenance,
    ) -> Result<CampaignId, CoreError> {
        self.connection.execute(
            "INSERT INTO campaigns (target, status, tree_provenance) VALUES (?1, ?2, ?3)",
            params![
                target,
                CampaignStatus::Running.as_str(),
                tree_provenance.as_str()
            ],
        )?;
        Ok(self.connection.last_insert_rowid())
    }

    pub fn campaign(&self, campaign_id: CampaignId) -> Result<Campaign, CoreError> {
        self.connection
            .query_row(
                "SELECT id, target, status, tree_provenance, created_at \
                 FROM campaigns WHERE id = ?1",
                [campaign_id],
                campaign_from_row,
            )
            .optional()?
            .ok_or(CoreError::CampaignNotFound { campaign_id })
    }

    pub fn campaigns(&self) -> Result<Vec<Campaign>, CoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, target, status, tree_provenance, created_at \
             FROM campaigns ORDER BY id ASC",
        )?;
        let rows = statement.query_map([], campaign_from_row)?;
        let mut campaigns = Vec::new();
        for row in rows {
            campaigns.push(row?);
        }
        Ok(campaigns)
    }

    pub fn set_campaign_status(
        &self,
        campaign_id: CampaignId,
        status: CampaignStatus,
    ) -> Result<(), CoreError> {
        let changed = self.connection.execute(
            "UPDATE campaigns SET status = ?1 WHERE id = ?2",
            params![status.as_str(), campaign_id],
        )?;
        if changed == 0 {
            return Err(CoreError::CampaignNotFound { campaign_id });
        }
        Ok(())
    }

    pub fn insert_crash(
        &self,
        campaign_id: CampaignId,
        input: &[u8],
        sanitizer_report: &str,
    ) -> Result<CrashId, CoreError> {
        self.campaign(campaign_id)?;
        let report = SanitizerReport::parse(sanitizer_report);
        let hash = stack_hash(&report);
        self.connection.execute(
            "INSERT INTO crashes (campaign_id, input, sanitizer_report, stack_hash) \
             VALUES (?1, ?2, ?3, ?4)",
            params![campaign_id, input, sanitizer_report, hash],
        )?;
        Ok(self.connection.last_insert_rowid())
    }

    pub fn crashes_for_campaign(&self, campaign_id: CampaignId) -> Result<Vec<Crash>, CoreError> {
        self.campaign(campaign_id)?;
        let mut statement = self.connection.prepare(
            "SELECT id, campaign_id, input, sanitizer_report \
             FROM crashes WHERE campaign_id = ?1 ORDER BY id ASC",
        )?;
        let rows = statement.query_map([campaign_id], |row| {
            Ok((
                row.get::<_, CrashId>(0)?,
                row.get::<_, CampaignId>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;

        let mut crashes = Vec::new();
        for row in rows {
            let (id, campaign_id, input, sanitizer_report) = row?;
            let report = SanitizerReport::parse(&sanitizer_report);
            crashes.push(Crash {
                id,
                campaign_id,
                input,
                stack_hash: stack_hash(&report),
                sanitizer_report,
            });
        }
        Ok(crashes)
    }
}

fn campaign_from_row(row: &Row<'_>) -> rusqlite::Result<Campaign> {
    let status: String = row.get(2)?;
    let tree_provenance: Option<String> = row.get(3)?;
    Ok(Campaign {
        id: row.get(0)?,
        target: row.get(1)?,
        status: CampaignStatus::from_db(&status),
        tree_provenance: TreeProvenance::from_db(tree_provenance.as_deref()),
        created_at: row.get(4)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::{CrashGroup, group_crashes};

    const REPORT: &str = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x10
WRITE of size 1 at 0x10 thread T0
    #0 0x20 in oob_write /src/a.c:7:16
    #1 0x30 in main /src/a.c:17:5
    #2 0x40  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7) (BuildId: abc)
";

    const OTHER_REPORT: &str = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x10
WRITE of size 1 at 0x10 thread T0
    #0 0x20 in other_write /src/b.c:9:3
    #1 0x30 in main /src/b.c:19:5
";

    #[test]
    fn creates_and_reads_a_campaign() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        let campaign = store.campaign(id).unwrap();
        assert_eq!(campaign.id, id);
        assert_eq!(campaign.target, "libpng");
        assert_eq!(campaign.status, CampaignStatus::Running);
        assert_eq!(campaign.tree_provenance, TreeProvenance::Field);
        assert!(!campaign.created_at.is_empty());
    }

    #[test]
    fn updates_campaign_status() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        store
            .set_campaign_status(id, CampaignStatus::Completed)
            .unwrap();
        assert_eq!(
            store.campaign(id).unwrap().status,
            CampaignStatus::Completed
        );
    }

    #[test]
    fn missing_campaign_is_a_named_error() {
        let store = Store::open_in_memory().unwrap();
        let error = store.campaign(99).unwrap_err();
        assert!(matches!(
            error,
            CoreError::CampaignNotFound { campaign_id: 99 }
        ));

        let error = store.insert_crash(99, b"x", REPORT).unwrap_err();
        assert!(matches!(
            error,
            CoreError::CampaignNotFound { campaign_id: 99 }
        ));
    }

    #[test]
    fn inserts_and_reads_crashes_with_input_bytes() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        let input = vec![0x89, b'P', b'N', b'G', 0x00, 0xff];
        let crash_id = store.insert_crash(id, &input, REPORT).unwrap();

        let crashes = store.crashes_for_campaign(id).unwrap();
        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].id, crash_id);
        assert_eq!(crashes[0].campaign_id, id);
        assert_eq!(crashes[0].input, input);
        assert_eq!(crashes[0].sanitizer_report, REPORT);
        assert!(crashes[0].stack_hash.is_some());
    }

    #[test]
    fn cached_hash_is_never_trusted_on_read() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        let crash_id = store.insert_crash(id, b"x", REPORT).unwrap();
        let expected = store.crashes_for_campaign(id).unwrap()[0]
            .stack_hash
            .clone()
            .unwrap();

        store
            .connection
            .execute(
                "UPDATE crashes SET stack_hash = 'tampered' WHERE id = ?1",
                [crash_id],
            )
            .unwrap();

        let crashes = store.crashes_for_campaign(id).unwrap();
        assert_eq!(crashes[0].stack_hash.as_deref(), Some(expected.as_str()));
        assert_ne!(crashes[0].stack_hash.as_deref(), Some("tampered"));
    }

    #[test]
    fn legacy_null_provenance_is_unknown() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        store
            .connection
            .execute(
                "UPDATE campaigns SET tree_provenance = NULL WHERE id = ?1",
                [id],
            )
            .unwrap();
        assert_eq!(
            store.campaign(id).unwrap().tree_provenance,
            TreeProvenance::Unknown
        );
    }

    #[test]
    fn unknown_status_is_not_guessed() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        store
            .connection
            .execute("UPDATE campaigns SET status = 'paused' WHERE id = ?1", [id])
            .unwrap();
        assert_eq!(store.campaign(id).unwrap().status, CampaignStatus::Unknown);
    }

    #[test]
    fn grouping_uses_recomputed_hashes() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .create_campaign("libpng", TreeProvenance::Field)
            .unwrap();
        store.insert_crash(id, b"a", REPORT).unwrap();
        store.insert_crash(id, b"b", REPORT).unwrap();
        store.insert_crash(id, b"c", OTHER_REPORT).unwrap();

        let crashes = store.crashes_for_campaign(id).unwrap();
        let groups = group_crashes(&crashes);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups.iter().map(CrashGroup::len).sum::<usize>(), 3);
    }

    #[test]
    fn database_persists_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("redzone.db");
        let campaign_id = {
            let store = Store::open(&path).unwrap();
            let id = store
                .create_campaign("libpng", TreeProvenance::Field)
                .unwrap();
            store.insert_crash(id, b"seed", REPORT).unwrap();
            id
        };

        let store = Store::open(&path).unwrap();
        let campaign = store.campaign(campaign_id).unwrap();
        assert_eq!(campaign.target, "libpng");
        assert_eq!(store.crashes_for_campaign(campaign_id).unwrap().len(), 1);
    }

    #[test]
    fn lists_campaigns_in_insertion_order() {
        let store = Store::open_in_memory().unwrap();
        let first = store.create_campaign("one", TreeProvenance::Field).unwrap();
        let second = store
            .create_campaign("two", TreeProvenance::Unknown)
            .unwrap();
        let campaigns = store.campaigns().unwrap();
        assert_eq!(
            campaigns
                .iter()
                .map(|campaign| campaign.id)
                .collect::<Vec<_>>(),
            vec![first, second]
        );
    }
}
