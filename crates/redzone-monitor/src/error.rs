use redzone_core::{CampaignId, CoreError};
use redzone_fuzz::FuzzError;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MonitorError {
    #[error(
        "campaign {campaign_id} was not found. Run `redzone campaigns` or check the selected id."
    )]
    CampaignNotFound { campaign_id: CampaignId },

    #[error("store error: {source}. Check the database path and locks.")]
    Store {
        #[source]
        source: CoreError,
    },

    #[error("findings error: {source}. Check the findings directory and AFL++ output.")]
    Fuzz {
        #[from]
        source: FuzzError,
    },
}

impl MonitorError {
    pub(crate) fn from_store(error: CoreError) -> Self {
        match error {
            CoreError::CampaignNotFound { campaign_id } => Self::CampaignNotFound { campaign_id },
            other => Self::Store { source: other },
        }
    }
}
