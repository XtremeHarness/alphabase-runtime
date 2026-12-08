//! A response that ends in a recoverable state is corrected in history and
//! the same turn continues; repeated recoveries without progress stop it.

use anyhow::Result;
use codex_core::TurnInputRequest;
use codex_features::Feature;
use codex_protocol::protocol::EventMsg;
use codex_protocol::user_input::UserInput;
use core_test_support::responses::ResponseMock;
use core_test_support::responses::ev_assistant_message;
use core_test_support::responses::ev_completed;
use core_test_support::responses::ev_function_call;
use core_test_support::responses::ev_reasoning_item;
use core_test_support::responses::ev_response_created;
use core_test_support::responses::mount_sse_sequence;
use core_test_support::responses::sse;
use core_test_support::responses::start_mock_server;
use core_test_support::skip_if_no_network;
use core_test_support::test_codex::test_codex;
use core_test_support::wait_for_event;
use pretty_assertions::assert_eq;
use serde_json::Value;
use serde_json::json;

const RECOVERY_MARKER: &str = "<runtime_recovery>";

/// A turn that recovers several times runs deeper futures than the default
/// test thread stack holds in a debug build.
fn on_large_stack<Fut>(name: &str, test: fn() -> Fut) -> Result<()>
where
    Fut: std::future::Future<Output = Result<()>> + 'static,
{
    std::thread::Builder::new()
        .name(name.to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .build()?
                .block_on(test())
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("test thread panicked"))?
}

/// Runs one turn against the given responses and returns the requests sent
/// and every error message the turn reported.
async fn run_turn(responses: Vec<Vec<Value>>) -> Result<(ResponseMock, Vec<String>)> {
    let server = start_mock_server().await;
    let mock = mount_sse_sequence(&server, responses.into_iter().map(sse).collect()).await;
    let test = test_codex()
        .with_config(|config| {
            let _ = config.features.enable(Feature::TurnRecovery);
        })
        .build(&server)
        .await?;
    test.codex
        .start_or_steer_turn(TurnInputRequest::user_input(vec![UserInput::Text {
            text: "patch the file".into(),
            text_elements: Vec::new(),
        }]))
        .await?;
    let mut errors = Vec::new();
    loop {
        match wait_for_event(&test.codex, |_| true).await {
            EventMsg::Error(error) => errors.push(error.message),
            EventMsg::TurnComplete(_) => break,
            _ => {}
        }
    }
    Ok((mock, errors))
}

fn recovery_notes(mock: &ResponseMock, request: usize) -> Vec<String> {
    mock.requests()[request]
        .message_input_texts("user")
        .into_iter()
        .filter(|text| text.contains(RECOVERY_MARKER))
        .collect()
}

fn unfinished_call() -> Vec<Value> {
    vec![
        ev_response_created("resp-1"),
        json!({
            "type": "response.output_item.added",
            "output_index": 0,
            "item": {
                "type": "function_call",
                "id": "fc_unfinished",
                "call_id": "call-unfinished",
                "name": "apply_patch",
                "arguments": "",
            },
        }),
        json!({
            "type": "response.function_call_arguments.delta",
            "item_id": "fc_unfinished",
            "output_index": 0,
            "delta": "{\"patch\":\"*** Begin Patch\\n",
        }),
    ]
}

#[test]
fn an_unfinished_tool_call_gets_an_error_result_and_the_turn_continues() -> Result<()> {
    on_large_stack(
        "an_unfinished_tool_call_gets_an_error_result_and_the_turn_continues",
        an_unfinished_tool_call_gets_an_error_result_and_the_turn_continues_impl,
    )
}

async fn an_unfinished_tool_call_gets_an_error_result_and_the_turn_continues_impl() -> Result<()> {
    skip_if_no_network!(Ok(()));
    let mut first = unfinished_call();
    first.push(ev_completed("resp-1"));
    let (mock, errors) = run_turn(vec![
        first,
        vec![
            ev_response_created("resp-2"),
            ev_assistant_message("msg-2", "Done."),
            ev_completed("resp-2"),
        ],
    ])
    .await?;
    assert_eq!(errors, Vec::<String>::new());
    let requests = mock.requests();
    assert_eq!(requests.len(), 2);
    // The call never ran, so it is never recorded as a call with a result.
    assert!(!requests[1].has_function_call("call-unfinished"));
    let notes = recovery_notes(&mock, 1);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("cause: unfinished_tool"), "{}", notes[0]);
    assert!(
        notes[0].contains("The unfinished call to apply_patch did not run"),
        "{}",
        notes[0]
    );
    Ok(())
}

#[test]
fn a_response_cut_off_at_the_output_limit_continues_without_an_identical_retry() -> Result<()> {
    on_large_stack(
        "a_response_cut_off_at_the_output_limit_continues_without_an_identical_retry",
        a_response_cut_off_at_the_output_limit_continues_without_an_identical_retry_impl,
    )
}

async fn a_response_cut_off_at_the_output_limit_continues_without_an_identical_retry_impl()
-> Result<()> {
    skip_if_no_network!(Ok(()));
    let mut first = unfinished_call();
    first.push(json!({
        "type": "response.incomplete",
        "response": {"id": "resp-1", "incomplete_details": {"reason": "max_output_tokens"}},
    }));
    let (mock, errors) = run_turn(vec![
        first,
        vec![
            ev_response_created("resp-2"),
            ev_assistant_message("msg-2", "Done in smaller pieces."),
            ev_completed("resp-2"),
        ],
    ])
    .await?;
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(mock.requests().len(), 2);
    let notes = recovery_notes(&mock, 1);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("cause: output_limit"), "{}", notes[0]);
    // The cut-off call is named as not run, never dispatched or recorded.
    assert!(!mock.requests()[1].has_function_call("call-unfinished"));
    assert!(notes[0].contains("apply_patch did not run"), "{}", notes[0]);
    Ok(())
}

#[test]
fn a_turn_that_stops_without_a_reply_gets_one_answer_request() -> Result<()> {
    on_large_stack(
        "a_turn_that_stops_without_a_reply_gets_one_answer_request",
        a_turn_that_stops_without_a_reply_gets_one_answer_request_impl,
    )
}

async fn a_turn_that_stops_without_a_reply_gets_one_answer_request_impl() -> Result<()> {
    skip_if_no_network!(Ok(()));
    let (mock, errors) = run_turn(vec![
        vec![
            ev_response_created("resp-1"),
            ev_function_call("call-1", "no_such_tool", "{}"),
            ev_completed("resp-1"),
        ],
        // Reasoning only: the model stopped without writing a reply.
        vec![
            ev_response_created("resp-2"),
            ev_reasoning_item("rs-2", &["Finished."], &[]),
            ev_completed("resp-2"),
        ],
        vec![
            ev_response_created("resp-3"),
            ev_assistant_message("msg-3", "All done."),
            ev_completed("resp-3"),
        ],
    ])
    .await?;
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(mock.requests().len(), 3);
    assert!(recovery_notes(&mock, 1).is_empty());
    let notes = recovery_notes(&mock, 2);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("cause: missing_reply"), "{}", notes[0]);
    Ok(())
}

#[test]
fn recoveries_without_progress_stop_the_turn_with_a_specific_error() -> Result<()> {
    on_large_stack(
        "recoveries_without_progress_stop_the_turn_with_a_specific_error",
        recoveries_without_progress_stop_the_turn_with_a_specific_error_impl,
    )
}

async fn recoveries_without_progress_stop_the_turn_with_a_specific_error_impl() -> Result<()> {
    skip_if_no_network!(Ok(()));
    let empty = |id: &str| vec![ev_response_created(id), ev_completed(id)];
    let (mock, errors) = run_turn(vec![
        empty("resp-1"),
        empty("resp-2"),
        empty("resp-3"),
        empty("resp-4"),
    ])
    .await?;
    // Three recoveries, then the fourth empty response ends the turn.
    assert_eq!(mock.requests().len(), 4);
    assert!(
        recovery_notes(&mock, 3)
            .iter()
            .all(|note| note.contains("cause: empty_response"))
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with(
            "AlphaBase stopped recovering this turn after 3 attempts without progress"
        ),
        "{}",
        errors[0]
    );
    assert!(errors[0].contains("(empty_response)"), "{}", errors[0]);
    Ok(())
}

#[test]
fn repeated_malformed_calls_spend_the_allowance() -> Result<()> {
    on_large_stack(
        "repeated_malformed_calls_spend_the_allowance",
        repeated_malformed_calls_spend_the_allowance_impl,
    )
}

async fn repeated_malformed_calls_spend_the_allowance_impl() -> Result<()> {
    skip_if_no_network!(Ok(()));
    let malformed = |id: &str| {
        vec![
            ev_response_created(id),
            ev_function_call(
                &format!("call-{id}"),
                "no_such_tool",
                r#"{"cmd":"grep \d"}"#,
            ),
            ev_completed(id),
        ]
    };
    let (mock, errors) = run_turn(vec![
        malformed("resp-1"),
        malformed("resp-2"),
        malformed("resp-3"),
        malformed("resp-4"),
    ])
    .await?;
    assert_eq!(mock.requests().len(), 4);
    // The router's refusal reached the model each time; no extra note.
    assert!(recovery_notes(&mock, 3).is_empty());
    let refusal = mock.requests()[1]
        .function_call_output_text("call-resp-1")
        .expect("refusal under the malformed call");
    assert!(refusal.contains("did not run"), "{refusal}");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("(malformed_tool_call)"), "{}", errors[0]);
    Ok(())
}

#[test]
fn a_textless_ending_after_an_answer_is_left_to_the_client() -> Result<()> {
    on_large_stack(
        "a_textless_ending_after_an_answer_is_left_to_the_client",
        a_textless_ending_after_an_answer_is_left_to_the_client_impl,
    )
}

async fn a_textless_ending_after_an_answer_is_left_to_the_client_impl() -> Result<()> {
    skip_if_no_network!(Ok(()));
    let (mock, errors) = run_turn(vec![
        vec![
            ev_response_created("resp-1"),
            ev_assistant_message("msg-1", "The file is patched."),
            ev_function_call("call-1", "no_such_tool", "{}"),
            ev_completed("resp-1"),
        ],
        vec![ev_response_created("resp-2"), ev_completed("resp-2")],
    ])
    .await?;
    assert_eq!(errors, Vec::<String>::new());
    assert_eq!(mock.requests().len(), 2);
    Ok(())
}
