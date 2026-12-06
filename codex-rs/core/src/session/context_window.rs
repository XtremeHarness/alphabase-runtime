use super::session::Session;
use super::turn_context::TurnContext;
use crate::config::Config;
use crate::state::MIN_WINDOW_BODY_TOKENS;
use codex_protocol::config_types::AutoCompactTokenLimitScope;
use codex_protocol::openai_models::ModelInfo;

#[derive(Debug)]
pub(crate) struct ContextWindowTokenStatus {
    // Full active context usage, independent of the configured auto-compact scope.
    pub(crate) active_context_tokens: i64,
    // Usage counted against `model_auto_compact_token_limit` for the current scope.
    pub(crate) auto_compact_scope_tokens: i64,
    pub(crate) auto_compact_scope_limit: Option<i64>,
    // Pending input belongs to the prefix until its first sample is observed.
    pub(crate) pending_scope_limit: Option<i64>,
    pub(crate) full_context_window_limit: Option<i64>,
    pub(crate) base_window_tokens_remaining: Option<i64>,
    pub(crate) auto_compact_window_prefill_tokens: Option<i64>,
    pub(crate) full_context_window_limit_reached: bool,
    pub(crate) token_limit_reached: bool,
}

/// How far past the largest proven request the next window may grow while the
/// provider has refused nothing: one quarter.
const PROVEN_TOTAL_GROWTH_DIVISOR: i64 = 4;

/// The body allowance for a window whose size the provider never declared.
///
/// The configured allowance is fixed when the turn starts, so it cannot follow
/// what the provider accepts during a long turn. The window may grow a step
/// past the largest request an earlier window sent without a refusal,
/// measured from this window's own prefix. A learned ceiling still caps the
/// total through `adaptive_full_limit`.
pub(crate) fn adaptive_body_limit(
    configured: Option<i64>,
    baseline: i64,
    proven_total: Option<i64>,
) -> Option<i64> {
    let configured = configured?;
    let Some(proven) = proven_total else {
        return Some(configured);
    };
    let target = proven.saturating_add(proven / PROVEN_TOTAL_GROWTH_DIVISOR);
    Some(configured.max(target.saturating_sub(baseline)))
}

/// Names the provider and model a window's evidence was observed on.
pub(crate) fn evidence_model(config: &Config, model_info: &ModelInfo) -> String {
    format!("{}/{}", config.model_provider_id, model_info.slug)
}

/// A ceiling learned from a size rejection caps the window like the model's own limit.
///
/// It never sits at or below the window's own prefix: a cap the prefix already
/// reaches would compact again before any request is sent, without end. The
/// window is left room to send one request; if the provider refuses that too,
/// nothing smaller can be learned and the turn reports the error.
pub(crate) fn adaptive_full_limit(
    full: Option<i64>,
    learned_ceiling: Option<i64>,
    baseline: i64,
) -> Option<i64> {
    let learned_ceiling =
        learned_ceiling.map(|ceiling| ceiling.max(baseline.saturating_add(MIN_WINDOW_BODY_TOKENS)));
    match (full, learned_ceiling) {
        (Some(full), Some(ceiling)) => Some(full.min(ceiling)),
        (None, ceiling) => ceiling,
        (full, None) => full,
    }
}

fn tokens_remaining(limit: Option<i64>, used: i64) -> Option<i64> {
    limit.map(|limit| limit.saturating_sub(used).max(0))
}

pub(crate) async fn context_window_token_status(
    sess: &Session,
    turn_context: &TurnContext,
) -> ContextWindowTokenStatus {
    context_window_token_status_with_config(
        sess,
        turn_context.config.as_ref(),
        turn_context.model_info().as_ref(),
    )
    .await
}

pub(crate) async fn context_window_token_status_for_model(
    sess: &Session,
    config: &Config,
    turn_context: &TurnContext,
    model_info: &ModelInfo,
) -> ContextWindowTokenStatus {
    let mut config = config.clone();
    config.token_budget = super::token_budget::resolve_token_budget(
        turn_context.configured_token_budget.as_ref(),
        turn_context.use_model_token_budget_defaults,
        model_info,
    );
    context_window_token_status_with_config(sess, &config, model_info).await
}

async fn context_window_token_status_with_config(
    sess: &Session,
    config: &Config,
    model_info: &ModelInfo,
) -> ContextWindowTokenStatus {
    let active_context_tokens = sess.get_total_token_usage().await;

    // Count either the full active context or only the tokens added after the initial prefix.
    let mut learned_ceiling_tokens = None;
    let mut window_baseline_tokens = active_context_tokens;
    let (auto_compact_scope_tokens, auto_compact_scope_limit, auto_compact_window_prefill_tokens) =
        match config.model_auto_compact_token_limit_scope {
            AutoCompactTokenLimitScope::Total => (
                active_context_tokens,
                model_info.auto_compact_token_limit(),
                None,
            ),
            AutoCompactTokenLimitScope::BodyAfterPrefix => {
                let window = sess
                    .auto_compact_window_snapshot_for(&evidence_model(config, model_info))
                    .await;
                let baseline = window.prefill_input_tokens.unwrap_or(active_context_tokens);

                learned_ceiling_tokens = window.learned_ceiling_tokens;
                window_baseline_tokens = baseline;
                let scope_limit = adaptive_body_limit(
                    config
                        .model_auto_compact_token_limit
                        .or_else(|| model_info.auto_compact_token_limit()),
                    baseline,
                    window.proven_total_tokens,
                );
                (
                    active_context_tokens.saturating_sub(baseline),
                    scope_limit,
                    window.prefill_input_tokens,
                )
            }
        };

    // The model's full context window is a hard cap, independent of the auto-compaction scope.
    let full_context_window_limit = adaptive_full_limit(
        model_info.resolved_context_window().map(|context_window| {
            context_window.saturating_mul(model_info.effective_context_window_percent) / 100
        }),
        learned_ceiling_tokens,
        window_baseline_tokens,
    );

    // Report remaining tokens against the base (unbuffered) window, capped by the full context.
    let base_window_tokens_remaining = [
        tokens_remaining(auto_compact_scope_limit, auto_compact_scope_tokens),
        tokens_remaining(full_context_window_limit, active_context_tokens),
    ]
    .into_iter()
    .flatten()
    .min();

    // Only reserve the fallback buffer when there is a fallback prompt to use it.
    let auto_compact_fallback_buffer_tokens = config
        .token_budget
        .as_ref()
        .map_or(0, crate::config::TokenBudgetConfig::fallback_buffer_tokens);
    let buffered_auto_compact_limit = auto_compact_scope_limit
        .map(|limit| limit.saturating_add(auto_compact_fallback_buffer_tokens));

    // Force compaction once the buffered window or the model's full context window is reached.
    let full_context_window_limit_reached =
        full_context_window_limit.is_some_and(|limit| active_context_tokens >= limit);
    let token_limit_reached = buffered_auto_compact_limit
        .is_some_and(|limit| auto_compact_scope_tokens >= limit)
        || full_context_window_limit_reached;

    ContextWindowTokenStatus {
        active_context_tokens,
        auto_compact_scope_tokens,
        auto_compact_scope_limit,
        pending_scope_limit: buffered_auto_compact_limit.filter(|_| {
            config.model_auto_compact_token_limit_scope == AutoCompactTokenLimitScope::Total
                || auto_compact_window_prefill_tokens.is_some()
        }),
        full_context_window_limit,
        base_window_tokens_remaining,
        auto_compact_window_prefill_tokens,
        full_context_window_limit_reached,
        token_limit_reached,
    }
}

#[cfg(test)]
mod adaptive_limit_tests {
    use super::adaptive_body_limit;
    use super::adaptive_full_limit;
    use pretty_assertions::assert_eq;

    #[test]
    fn body_allowance_grows_a_step_past_what_an_earlier_window_proved() {
        // Nothing proven yet: the configured allowance.
        assert_eq!(
            adaptive_body_limit(Some(63_488), 26_000, None),
            Some(63_488)
        );
        // 89K proven; this window starts at 36K and may reach 111,250 in total.
        assert_eq!(
            adaptive_body_limit(Some(63_488), 36_000, Some(89_000)),
            Some(75_250)
        );
        // A small proven total never lowers the configured allowance.
        assert_eq!(
            adaptive_body_limit(Some(63_488), 36_000, Some(40_000)),
            Some(63_488)
        );
        assert_eq!(adaptive_body_limit(None, 36_000, Some(89_000)), None);
    }

    #[test]
    fn a_learned_ceiling_caps_the_window_like_the_model_limit() {
        assert_eq!(
            adaptive_full_limit(Some(120_627), None, 26_000),
            Some(120_627)
        );
        assert_eq!(
            adaptive_full_limit(Some(120_627), Some(52_000), 26_000),
            Some(52_000)
        );
        assert_eq!(
            adaptive_full_limit(Some(40_000), Some(52_000), 26_000),
            Some(40_000)
        );
        assert_eq!(
            adaptive_full_limit(None, Some(52_000), 26_000),
            Some(52_000)
        );
        assert_eq!(adaptive_full_limit(None, None, 26_000), None);
        // A ceiling the prefix already reaches would compact without ever
        // sending a request: the window keeps room for one.
        assert_eq!(
            adaptive_full_limit(Some(120_627), Some(30_000), 36_000),
            Some(40_096)
        );
        assert_eq!(
            adaptive_full_limit(Some(120_627), Some(36_000), 36_000),
            Some(40_096)
        );
    }
}
