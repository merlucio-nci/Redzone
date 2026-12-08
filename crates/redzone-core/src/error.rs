use thiserror::Error;

use crate::model::CampaignId;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CoreError {
    #[error(
        "database error: {source}. Check that the database path is writable, that its parent \
         directory exists, and that no other process is holding a lock."
    )]
    Database {
        #[from]
        source: rusqlite::Error,
    },

    #[error(
        "campaign {campaign_id} was not found. Run `redzone campaigns` to list existing campaign ids."
    )]
    CampaignNotFound { campaign_id: CampaignId },
}
