//! In-turn recovery: a response that ends in a recoverable state gets a
//! model-visible correction and the turn continues, instead of ending.
//!
//! Recovery is bounded by progress, not by failure type. Progress is a tool
//! call that can run or answer text. A turn may recover any number of
//! isolated problems, but it stops after a few recoveries in a row with no
//! progress between them.

use codex_protocol::error::CodexErr;
use codex_protocol::models::FunctionCallOutputBody;
use codex_protocol::models::FunctionCallOutputPayload;
use codex_protocol::models::ResponseItem;

use crate::context::ContextualUserFragment;
use crate::context::RecoveryCause;
use crate::context::RuntimeRecovery;
use crate::tools::router::UNPARSED_ARGUMENTS_KEY;

/// Recoveries a turn may make in a row without progress before it stops.
pub(crate) const MAX_RECOVERIES_WITHOUT_PROGRESS: u32 = 3;

/// Most of an unfinished call's text kept in history. The model wrote it and
/// may use it to reissue the call; the rest only costs context.
const MAX_SAVED_PARTIAL_ARGUMENTS: usize = 4_000;

/// The message the engine reports when the allowance is spent. The AlphaBase
/// sidecar reads this prefix; keep it stable.
pub(crate) const RECOVERY_EXHAUSTED_PREFIX: &str = "AlphaBase stopped recovering this turn";

/// A tool call that was opened in the stream but never completed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UnfinishedCall {
    pub(crate) call_id: String,
    pub(crate) name: String,
    pub(crate) namespace: Option<String>,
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

fn saved_partial(arguments: &str) -> String {
    if arguments.len() <= MAX_SAVED_PARTIAL_ARGUMENTS {
        return arguments.to_string();
    }
    let mut end = MAX_SAVED_PARTIAL_ARGUMENTS;
    while !arguments.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{}… [{} more characters not kept]",
        &arguments[..end],
        arguments.len() - end
    )
}

/// The items that record the recovery in history: each unfinished call with
/// an error result under its ID, then a note for the model.
pub(crate) fn recovery_items(pending: &PendingRecovery) -> Vec<ResponseItem> {
    let mut items = Vec::new();
    for call in &pending.unfinished {
        // The arguments are wrapped so the call can never run, and the
        // wrapper is an object every provider accepts when history replays.
        let arguments = serde_json::json!({
            UNPARSED_ARGUMENTS_KEY: saved_partial(&call.partial_arguments)
        })
        .to_string();
        items.push(ResponseItem::FunctionCall {
            id: None,
            name: call.name.clone(),
            namespace: call.namespace.clone(),
            arguments,
            encrypted_function_args: None,
            call_id: call.call_id.clone(),
            internal_chat_message_metadata_passthrough: None,
        });
        items.push(ResponseItem::FunctionCallOutput {
            id: None,
            call_id: Some(call.call_id.clone()),
            name: Some(call.name.clone()),
            namespace: call.namespace.clone(),
            internal_chat_message_metadata_passthrough: None,
            output: FunctionCallOutputPayload {
                body: FunctionCallOutputBody::Text(
                    "This call did not run: the response ended before its arguments were complete. \
                     Reissue it with complete arguments. If they are long, split the work into \
                     several smaller calls."
                        .to_string(),
                ),
                success: Some(false),
            },
        });
    }
    items.push(ContextualUserFragment::into(RuntimeRecovery::new(
        pending.cause,
    )));
    items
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
    fn unfinished_calls_get_a_non_runnable_call_and_an_error_result() {
        let pending = PendingRecovery {
            cause: RecoveryCause::UnfinishedTool,
            unfinished: vec![UnfinishedCall {
                call_id: "call-1".to_string(),
                name: "apply_patch".to_string(),
                namespace: None,
                partial_arguments: format!("{{\"patch\":\"{}", "x".repeat(10_000)),
            }],
        };
        let items = recovery_items(&pending);
        assert_eq!(items.len(), 3);
        let ResponseItem::FunctionCall {
            call_id, arguments, ..
        } = &items[0]
        else {
            panic!("expected a function call, got {:?}", items[0]);
        };
        assert_eq!(call_id, "call-1");
        assert!(crate::tools::router::malformed_arguments(arguments).is_some());
        let value: serde_json::Value = serde_json::from_str(arguments).expect("json");
        let kept = value[UNPARSED_ARGUMENTS_KEY].as_str().expect("text");
        assert!(kept.len() < 4_100 && kept.contains("more characters not kept"));
        let ResponseItem::FunctionCallOutput {
            call_id, output, ..
        } = &items[1]
        else {
            panic!("expected an output, got {:?}", items[1]);
        };
        assert_eq!(call_id.as_deref(), Some("call-1"));
        assert_eq!(output.success, Some(false));
        let ResponseItem::Message { role, content, .. } = &items[2] else {
            panic!("expected a note, got {:?}", items[2]);
        };
        assert_eq!(role, "user");
        assert!(content.iter().all(is_contextual_user_fragment));
        let ContentItem::InputText { text } = &content[0] else {
            panic!("expected text");
        };
        assert!(text.contains("cause: unfinished_tool"), "{text}");
    }

    #[test]
    fn a_note_alone_records_the_other_causes() {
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
    }
}
