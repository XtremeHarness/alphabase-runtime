//! In-turn recovery: a response that ends in a recoverable state gets a
//! model-visible note and the turn continues, instead of ending.
//!
//! Recovery is bounded by progress, not by failure type. Progress is a tool
//! call that can run or answer text. A turn may recover any number of
//! isolated problems, but it stops after a few recoveries in a row with no
//! progress between them.
//!
//! Nothing here records a tool call or a tool result: a call that never ran
//! must not appear as one that did (a synthetic call and output pair reads as
//! a completed tool to clients that replay raw items). The note names the
//! unfinished calls instead.

use codex_protocol::error::CodexErr;
use codex_protocol::models::ResponseItem;

use crate::context::ContextualUserFragment;
use crate::context::RecoveryCause;
use crate::context::RuntimeRecovery;

/// Recoveries a turn may make in a row without progress before it stops.
pub(crate) const MAX_RECOVERIES_WITHOUT_PROGRESS: u32 = 3;

/// The message the engine reports when the allowance is spent. The AlphaBase
/// sidecar reads this prefix and the cause code in parentheses; keep both stable.
pub(crate) const RECOVERY_EXHAUSTED_PREFIX: &str = "AlphaBase stopped recovering this turn";

/// A tool call that was opened in the stream but never completed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UnfinishedCall {
    pub(crate) call_id: String,
    pub(crate) name: String,
    pub(crate) partial_arguments: String,
}

/// What one sampling request left to recover, decided by the turn loop.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PendingRecovery {
    pub(crate) cause: RecoveryCause,
    pub(crate) unfinished: Vec<UnfinishedCall>,
}

#[derive(Debug, Default)]
pub(crate) struct RecoveryAllowance {
    without_progress: u32,
}

impl RecoveryAllowance {
    /// Records one sampling result. Progress restores the allowance; a
    /// recovery spends from it. Returns false once a recovery would exceed it.
    pub(crate) fn admit(&mut self, progress: bool, recovering: bool) -> bool {
        if progress {
            self.without_progress = 0;
        }
        if !recovering {
            return true;
        }
        self.without_progress += 1;
        self.without_progress <= MAX_RECOVERIES_WITHOUT_PROGRESS
    }
}

/// A response cut off at the provider's output limit. The Responses stream
/// reports it as an incomplete response with this reason.
pub(crate) fn is_output_limit_cutoff(error: &CodexErr) -> bool {
    error
        .to_string()
        .contains("Incomplete response returned, reason: max_output_tokens")
}

/// The items that record a recovery in history: one note for the model. A
/// malformed call needs none: the router's refusal already told the model.
pub(crate) fn recovery_items(pending: &PendingRecovery) -> Vec<ResponseItem> {
    if pending.cause == RecoveryCause::MalformedToolCall {
        return Vec::new();
    }
    let mut tools: Vec<String> = Vec::new();
    for call in &pending.unfinished {
        if !tools.contains(&call.name) {
            tools.push(call.name.clone());
        }
    }
    vec![ContextualUserFragment::into(RuntimeRecovery::new(
        pending.cause,
        tools,
    ))]
}

pub(crate) fn exhausted_message(cause: RecoveryCause) -> String {
    format!(
        "{RECOVERY_EXHAUSTED_PREFIX} after {MAX_RECOVERIES_WITHOUT_PROGRESS} attempts without progress: {} ({}).",
        cause.description(),
        cause.code()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::is_contextual_user_fragment;
    use codex_protocol::models::ContentItem;
    use pretty_assertions::assert_eq;

    #[test]
    fn progress_restores_the_allowance_and_repeated_recoveries_spend_it() {
        let mut allowance = RecoveryAllowance::default();
        for _ in 0..MAX_RECOVERIES_WITHOUT_PROGRESS {
            assert!(allowance.admit(false, true));
        }
        // A fourth recovery in a row with no progress is refused.
        assert!(!allowance.admit(false, true));

        let mut allowance = RecoveryAllowance::default();
        for _ in 0..10 {
            assert!(allowance.admit(false, true));
            assert!(allowance.admit(false, true));
            // Isolated problems separated by progress never run out.
            assert!(allowance.admit(true, false));
        }
        // Progress in the recovering response itself counts.
        assert!(allowance.admit(true, true));
        assert!(allowance.admit(false, false));
    }

    #[test]
    fn an_unfinished_call_is_named_in_a_note_never_recorded_as_a_call() {
        let pending = PendingRecovery {
            cause: RecoveryCause::UnfinishedTool,
            unfinished: vec![UnfinishedCall {
                call_id: "call-1".to_string(),
                name: "apply_patch".to_string(),
                partial_arguments: "{\"patch\":\"".to_string(),
            }],
        };
        let items = recovery_items(&pending);
        assert_eq!(items.len(), 1);
        let ResponseItem::Message { role, content, .. } = &items[0] else {
            panic!("expected a note, got {:?}", items[0]);
        };
        assert_eq!(role, "user");
        assert!(content.iter().all(is_contextual_user_fragment));
        let ContentItem::InputText { text } = &content[0] else {
            panic!("expected text");
        };
        assert!(text.contains("cause: unfinished_tool"), "{text}");
        assert!(text.contains("apply_patch"), "{text}");
    }

    #[test]
    fn a_malformed_call_spends_the_allowance_without_a_note() {
        assert!(
            recovery_items(&PendingRecovery {
                cause: RecoveryCause::MalformedToolCall,
                unfinished: Vec::new(),
            })
            .is_empty()
        );
        for cause in [
            RecoveryCause::OutputLimit,
            RecoveryCause::EmptyResponse,
            RecoveryCause::MissingReply,
        ] {
            let items = recovery_items(&PendingRecovery {
                cause,
                unfinished: Vec::new(),
            });
            assert_eq!(items.len(), 1);
        }
        assert!(
            exhausted_message(RecoveryCause::MissingReply).starts_with(RECOVERY_EXHAUSTED_PREFIX)
        );
        assert!(exhausted_message(RecoveryCause::MissingReply).ends_with("(missing_reply)."));
    }
}
