use redzone_surface::{EntryPoint, Refusal, SurfaceReport};

use crate::error::{HarnessError, Rejection};

pub fn select_entry<'a>(
    report: &'a SurfaceReport,
    name: Option<&str>,
) -> Result<&'a EntryPoint, HarnessError> {
    if let Some(name) = name {
        let entry = report
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or(HarnessError::Refused {
                rejection: Rejection::NoEntryPoint,
            })?;
        if let Some(refusal) = entry.refusal {
            return Err(HarnessError::Refused {
                rejection: map_refusal(refusal),
            });
        }
        return Ok(entry);
    }
    if let Some(entry) = report.entries.iter().find(|entry| entry.refusal.is_none()) {
        return Ok(entry);
    }
    let rejection = report
        .entries
        .iter()
        .find_map(|entry| entry.refusal)
        .map_or(Rejection::NoEntryPoint, map_refusal);
    Err(HarnessError::Refused { rejection })
}

pub fn select_entry_for_agent<'a>(
    report: &'a SurfaceReport,
    name: Option<&str>,
) -> Result<&'a EntryPoint, HarnessError> {
    if let Some(name) = name {
        return report
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or(HarnessError::Refused {
                rejection: Rejection::NoEntryPoint,
            });
    }
    report.entries.first().ok_or(HarnessError::Refused {
        rejection: Rejection::NoEntryPoint,
    })
}

fn map_refusal(refusal: Refusal) -> Rejection {
    match refusal {
        Refusal::UnsizedTextParam => Rejection::UnsizedTextParam,
        Refusal::UnsupportedShape => Rejection::UnsupportedShape,
        Refusal::NoProducer => Rejection::NoProducer,
        Refusal::ProducerNeedsInput => Rejection::ProducerNeedsInput,
        Refusal::NoConsumer => Rejection::NoConsumer,
        Refusal::CallbackSignatureUnsupported => Rejection::CallbackSignatureUnsupported,
        Refusal::NotInPublicHeader => Rejection::NotInPublicHeader,
        Refusal::NoEntryPoints => Rejection::NoEntryPoint,
    }
}
