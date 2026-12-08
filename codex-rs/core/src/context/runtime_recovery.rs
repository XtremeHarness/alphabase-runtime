use super::ContextualUserFragment;
use codex_protocol::models::ContentItemKind;

/// Why the engine continued a turn on its own instead of ending it. The
/// stable codes are read by the AlphaBase bridge for reliability reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryCause {
    /// A tool call started streaming and never became a complete call.
    UnfinishedTool,
    /// The response reached the provider's output limit and was cut off.
    OutputLimit,
    /// The response had no text, reasoning or tool call at all.
    EmptyResponse,
    /// The model stopped after tool work without writing a reply.
    MissingReply,
}

impl RecoveryCause {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::UnfinishedTool => "unfinished_tool",
            Self::OutputLimit => "output_limit",
            Self::EmptyResponse => "empty_response",
            Self::MissingReply => "missing_reply",
        }
    }

    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::UnfinishedTool => "a tool call kept ending before it was complete",
            Self::OutputLimit => "the response kept reaching the provider's output limit",
            Self::EmptyResponse => "the model kept returning empty responses",
            Self::MissingReply => "the model kept stopping without a reply",
        }
    }
}

/// A model-visible note that says what went wrong in the previous response
/// and how to continue from the saved results.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RuntimeRecovery {
    cause: RecoveryCause,
}

impl RuntimeRecovery {
    pub(crate) fn new(cause: RecoveryCause) -> Self {
        Self { cause }
    }
}

impl ContextualUserFragment for RuntimeRecovery {
    fn content_kind(&self) -> ContentItemKind {
        ContentItemKind("runtime.recovery".to_string())
    }

    fn role(&self) -> &'static str {
        "user"
    }

    fn markers(&self) -> (&'static str, &'static str) {
        Self::type_markers()
    }

    fn type_markers() -> (&'static str, &'static str) {
        ("<runtime_recovery>", "</runtime_recovery>")
    }

    fn body(&self) -> String {
        let guidance = match self.cause {
            RecoveryCause::UnfinishedTool => {
                "Your previous response ended before a tool call was complete, so that call did not run. \
                 Its error result is saved under the call. Reissue only that call with complete arguments. \
                 If they are long, split the work into several smaller calls, such as smaller patches."
            }
            RecoveryCause::OutputLimit => {
                "Your previous response reached the provider's output limit and was cut off. Its unfinished \
                 text and any unfinished tool call were not saved and did not run. Completed tool results are \
                 saved: continue from them without repeating completed work. Keep each response and each tool \
                 call well within the limit, and put long content into files in several smaller writes."
            }
            RecoveryCause::EmptyResponse => {
                "Your previous response was empty. Continue the task from the saved results: take the next \
                 necessary step, or, if the work is complete, write the final reply."
            }
            RecoveryCause::MissingReply => {
                "You stopped without a reply to the user. If the task is complete, write the final reply now \
                 from the saved results. If work remains, take only the next necessary step. Do not repeat \
                 completed work."
            }
        };
        format!("\ncause: {}\n{guidance}\n", self.cause.code())
    }
}
