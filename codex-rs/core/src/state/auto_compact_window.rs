use codex_protocol::protocol::TokenUsage;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AutoCompactWindowIds {
    pub(crate) first_window_id: Uuid,
    pub(crate) previous_window_id: Option<Uuid>,
    pub(crate) window_id: Uuid,
}

impl AutoCompactWindowIds {
    pub(crate) fn new_initial() -> Self {
        let window_id = Uuid::now_v7();
        Self {
            first_window_id: window_id,
            previous_window_id: None,
            window_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AutoCompactWindowSnapshot {
    pub(crate) prefill_input_tokens: Option<i64>,
    /// Total the provider is known to refuse above. Learned when it rejected a
    /// request for size; lower than the window the engine was told.
    pub(crate) learned_ceiling_tokens: Option<i64>,
    /// Largest request an earlier window sent without being refused. While no
    /// ceiling is known, the next window may grow a step beyond it.
    pub(crate) proven_total_tokens: Option<i64>,
}

/// A size rejection lowers a known ceiling by at least this share, so repeated
/// rejections always make progress.
const CEILING_STEP_PERCENT: i64 = 90;

/// Room a window always keeps above its own prefix, whatever ceiling was learned.
pub(crate) const MIN_WINDOW_BODY_TOKENS: i64 = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoCompactWindowPrefill {
    ServerObserved(i64),
    Estimated(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AutoCompactWindow {
    window_number: u64,
    ids: AutoCompactWindowIds,
    new_context_window_requested: bool,
    /// Absolute input-token baseline for the current compaction window.
    ///
    /// `body_after_prefix` subtracts this from later active-context usage. It is
    /// not the growth itself; server-observed usage replaces estimated
    /// resume/recompute baselines when available.
    prefill_input_tokens: Option<AutoCompactWindowPrefill>,
    token_budget_reminder_delivered: bool,
    auto_compact_fallback_delivered: bool,
    /// Largest request input the provider answered in the current window.
    window_accepted_input_tokens: Option<i64>,
    /// The provider refused a request in the current window, so what the
    /// window sent is not proof that the next may grow.
    window_rejected: bool,
    learned_ceiling_tokens: Option<i64>,
    proven_total_tokens: Option<i64>,
    /// Provider and model the evidence above was observed on. Another model
    /// has its own limits, so the evidence does not carry over.
    evidence_model: Option<String>,
}

impl AutoCompactWindow {
    pub(super) fn new_with_ids(ids: AutoCompactWindowIds) -> Self {
        Self {
            window_number: 0,
            ids,
            new_context_window_requested: false,
            prefill_input_tokens: None,
            token_budget_reminder_delivered: false,
            auto_compact_fallback_delivered: false,
            window_accepted_input_tokens: None,
            window_rejected: false,
            learned_ceiling_tokens: None,
            proven_total_tokens: None,
            evidence_model: None,
        }
    }

    /// Evidence belongs to one provider and model; drop it when they change.
    fn keep_evidence_for(&mut self, model: &str) {
        if self.evidence_model.as_deref() == Some(model) {
            return;
        }
        self.window_accepted_input_tokens = None;
        self.window_rejected = false;
        self.learned_ceiling_tokens = None;
        self.proven_total_tokens = None;
        self.evidence_model = Some(model.to_string());
    }

    fn prefill_tokens(&self) -> Option<i64> {
        match self.prefill_input_tokens {
            Some(AutoCompactWindowPrefill::ServerObserved(tokens))
            | Some(AutoCompactWindowPrefill::Estimated(tokens)) => Some(tokens),
            None => None,
        }
    }

    /// A sampling request of this input size was answered by `model`.
    pub(super) fn record_accepted_input(&mut self, model: &str, input_tokens: i64) {
        self.keep_evidence_for(model);
        if input_tokens <= 0 {
            return;
        }
        self.window_accepted_input_tokens = Some(
            self.window_accepted_input_tokens
                .map_or(input_tokens, |accepted| accepted.max(input_tokens)),
        );
    }

    /// `model` refused a request for size. Returns whether the next window will
    /// be held to a lower total, which is what makes another recovery worth
    /// attempting.
    ///
    /// The ceiling becomes the largest request this window had answered, or a
    /// step below the known ceiling when the window had already reached it.
    /// Nothing is learned when the window has no answered request: the request
    /// that opens it does not fit, and compacting again cannot make it smaller.
    /// A window always keeps `MIN_WINDOW_BODY_TOKENS` above its own prefix, so a
    /// ceiling that is already at that floor cannot be lowered in effect.
    pub(super) fn learn_ceiling_from_rejection(&mut self, model: &str) -> bool {
        self.keep_evidence_for(model);
        self.window_rejected = true;
        let Some(accepted) = self.window_accepted_input_tokens else {
            return false;
        };
        let known = self.learned_ceiling_tokens;
        let ceiling = match known {
            Some(known) if accepted >= known => known.saturating_mul(CEILING_STEP_PERCENT) / 100,
            _ => accepted,
        };
        if ceiling <= 0 {
            return false;
        }
        self.learned_ceiling_tokens = Some(ceiling);
        let floor = self
            .prefill_tokens()
            .map_or(0, |prefill| prefill.saturating_add(MIN_WINDOW_BODY_TOKENS));
        known.is_none_or(|known| ceiling.max(floor) < known.max(floor))
    }

    pub(super) fn clear_prefill(&mut self) {
        self.prefill_input_tokens = None;
    }

    pub(super) fn window_number(&self) -> u64 {
        self.window_number
    }

    pub(super) fn ids(&self) -> AutoCompactWindowIds {
        self.ids
    }

    pub(super) fn restore(&mut self, window_number: u64, ids: AutoCompactWindowIds) {
        self.window_number = window_number;
        self.ids = ids;
        // What was observed belongs to the window that was left.
        self.window_accepted_input_tokens = None;
        self.window_rejected = false;
    }

    pub(super) fn advance(&mut self) -> (u64, AutoCompactWindowIds) {
        self.window_number = self.window_number.saturating_add(1);
        self.ids.previous_window_id = Some(self.ids.window_id);
        self.ids.window_id = Uuid::now_v7();
        self.new_context_window_requested = false;
        self.token_budget_reminder_delivered = false;
        self.auto_compact_fallback_delivered = false;
        // What the closing window sent without a refusal is proven for the next.
        let accepted = self.window_accepted_input_tokens.take();
        let rejected = std::mem::replace(&mut self.window_rejected, false);
        if let Some(accepted) = accepted.filter(|_| !rejected) {
            self.proven_total_tokens = Some(
                self.proven_total_tokens
                    .map_or(accepted, |proven| proven.max(accepted)),
            );
        }
        (self.window_number, self.ids)
    }

    pub(super) fn claim_token_budget_reminder(&mut self) -> bool {
        !std::mem::replace(&mut self.token_budget_reminder_delivered, true)
    }

    pub(super) fn claim_auto_compact_fallback(&mut self) -> bool {
        !std::mem::replace(&mut self.auto_compact_fallback_delivered, true)
    }

    pub(super) fn request_new_context_window(&mut self) {
        self.new_context_window_requested = true;
    }

    pub(super) fn take_new_context_window_request(&mut self) -> bool {
        let requested = self.new_context_window_requested;
        self.new_context_window_requested = false;
        requested
    }

    /// Records the request-input side of the first server usage sample. The
    /// sampled output from that response is body growth and should remain
    /// counted against the scoped auto-compact budget.
    pub(super) fn ensure_server_observed_prefill_from_usage(&mut self, usage: &TokenUsage) {
        if matches!(
            self.prefill_input_tokens,
            Some(AutoCompactWindowPrefill::ServerObserved(_))
        ) {
            return;
        }

        self.prefill_input_tokens = Some(AutoCompactWindowPrefill::ServerObserved(
            usage.input_tokens.max(0),
        ));
    }

    pub(super) fn set_estimated_prefill(&mut self, tokens: i64) {
        if matches!(
            self.prefill_input_tokens,
            Some(AutoCompactWindowPrefill::ServerObserved(_))
        ) {
            return;
        }

        self.prefill_input_tokens = Some(AutoCompactWindowPrefill::Estimated(tokens.max(0)));
    }

    /// The window as `model` should see it: evidence observed on another
    /// provider or model is left out.
    pub(super) fn snapshot_for(&self, model: Option<&str>) -> AutoCompactWindowSnapshot {
        let same_model = model.is_some() && self.evidence_model.as_deref() == model;
        AutoCompactWindowSnapshot {
            prefill_input_tokens: self.prefill_tokens(),
            learned_ceiling_tokens: self.learned_ceiling_tokens.filter(|_| same_model),
            proven_total_tokens: self.proven_total_tokens.filter(|_| same_model),
        }
    }

    pub(super) fn snapshot(&self) -> AutoCompactWindowSnapshot {
        self.snapshot_for(self.evidence_model.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn tracks_prefill_and_window_boundaries() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());

        assert_eq!(window.window_number(), 0);
        let initial_window_id = window.ids().window_id;
        assert_eq!(initial_window_id.get_version_num(), 7);
        assert_eq!(
            window.ids(),
            AutoCompactWindowIds {
                first_window_id: initial_window_id,
                previous_window_id: None,
                window_id: initial_window_id,
            }
        );
        let first_window_id = initial_window_id;
        let restored_window_id = Uuid::now_v7();
        let restored_previous_window_id = Uuid::now_v7();
        window.restore(
            /*window_number*/ 3,
            AutoCompactWindowIds {
                first_window_id,
                previous_window_id: Some(restored_previous_window_id),
                window_id: restored_window_id,
            },
        );
        assert_eq!(window.window_number(), 3);
        assert_eq!(window.ids().window_id, restored_window_id);
        assert!(window.claim_token_budget_reminder());
        assert!(!window.claim_token_budget_reminder());
        assert!(window.claim_auto_compact_fallback());
        assert!(!window.claim_auto_compact_fallback());
        window.request_new_context_window();
        assert!(window.take_new_context_window_request());
        assert!(!window.take_new_context_window_request());
        window.request_new_context_window();
        let (window_number, ids) = window.advance();
        assert_eq!(window_number, 4);
        assert_eq!(window.window_number(), 4);
        assert_eq!(window.ids(), ids);
        assert_eq!(ids.first_window_id, first_window_id);
        assert_eq!(ids.previous_window_id, Some(restored_window_id));
        assert_eq!(ids.window_id.get_version_num(), 7);
        assert_ne!(ids.window_id, restored_window_id);
        assert!(!window.take_new_context_window_request());
        assert!(window.claim_token_budget_reminder());
        assert!(window.claim_auto_compact_fallback());

        assert_eq!(
            window.snapshot(),
            AutoCompactWindowSnapshot {
                prefill_input_tokens: None,
                learned_ceiling_tokens: None,
                proven_total_tokens: None,
            }
        );

        window.set_estimated_prefill(/*tokens*/ 150);
        assert_eq!(
            window.snapshot(),
            AutoCompactWindowSnapshot {
                prefill_input_tokens: Some(150),
                learned_ceiling_tokens: None,
                proven_total_tokens: None,
            }
        );

        window.ensure_server_observed_prefill_from_usage(&TokenUsage {
            input_tokens: 120,
            total_tokens: 170,
            ..Default::default()
        });
        assert_eq!(
            window.snapshot(),
            AutoCompactWindowSnapshot {
                prefill_input_tokens: Some(120),
                learned_ceiling_tokens: None,
                proven_total_tokens: None,
            }
        );

        window.ensure_server_observed_prefill_from_usage(&TokenUsage {
            input_tokens: 130,
            total_tokens: 180,
            ..Default::default()
        });
        window.set_estimated_prefill(/*tokens*/ 90);
        assert_eq!(
            window.snapshot(),
            AutoCompactWindowSnapshot {
                prefill_input_tokens: Some(120),
                learned_ceiling_tokens: None,
                proven_total_tokens: None,
            }
        );
    }

    const MODEL: &str = "provider/model";

    #[test]
    fn a_rejection_lowers_the_ceiling_to_what_the_window_had_accepted() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());

        // The request that opens a window was refused: nothing smaller to fall back to.
        assert!(!window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(window.snapshot().learned_ceiling_tokens, None);

        window.record_accepted_input(MODEL, /*input_tokens*/ 30_000);
        window.record_accepted_input(MODEL, /*input_tokens*/ 52_000);
        window.record_accepted_input(MODEL, /*input_tokens*/ 41_000);
        window.record_accepted_input(MODEL, /*input_tokens*/ 0);
        assert!(window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(window.snapshot().learned_ceiling_tokens, Some(52_000));

        // Refused again at the ceiling: step down so the next attempt differs.
        assert!(window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(window.snapshot().learned_ceiling_tokens, Some(46_800));

        // A new window refused below the ceiling learns exactly what it had sent.
        window.advance();
        assert!(!window.learn_ceiling_from_rejection(MODEL));
        window.record_accepted_input(MODEL, /*input_tokens*/ 45_000);
        assert!(window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(window.snapshot().learned_ceiling_tokens, Some(45_000));

        window.advance();
        window.record_accepted_input(MODEL, /*input_tokens*/ 20_000);
        assert!(window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(window.snapshot().learned_ceiling_tokens, Some(20_000));
    }

    #[test]
    fn a_ceiling_at_the_prefix_floor_is_not_worth_another_recovery() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());
        window.set_estimated_prefill(39_000);
        window.record_accepted_input(MODEL, /*input_tokens*/ 40_000);
        assert!(window.learn_ceiling_from_rejection(MODEL));

        // The next window keeps 4,096 above its 39,000 prefix whatever is
        // learned, so a lower ceiling would not change what it sends.
        window.advance();
        window.record_accepted_input(MODEL, /*input_tokens*/ 39_500);
        assert!(!window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(window.snapshot().learned_ceiling_tokens, Some(39_500));
    }

    #[test]
    fn a_rejected_window_proves_nothing_for_the_next() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());
        window.record_accepted_input(MODEL, /*input_tokens*/ 50_000);
        assert!(window.learn_ceiling_from_rejection(MODEL));
        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, None);

        // The window after it closes cleanly and is proven again.
        window.record_accepted_input(MODEL, /*input_tokens*/ 30_000);
        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, Some(30_000));
    }

    #[test]
    fn evidence_does_not_carry_to_another_model() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());
        window.record_accepted_input(MODEL, /*input_tokens*/ 50_000);
        assert!(window.learn_ceiling_from_rejection(MODEL));
        assert_eq!(
            window.snapshot_for(Some(MODEL)).learned_ceiling_tokens,
            Some(50_000)
        );

        // Asking on behalf of another model shows none of it and changes nothing.
        assert_eq!(
            window
                .snapshot_for(Some("provider/other"))
                .learned_ceiling_tokens,
            None
        );
        assert_eq!(window.snapshot().learned_ceiling_tokens, Some(50_000));

        // Sampling with another model starts its evidence over; its first
        // rejection cannot learn from what the earlier model accepted.
        assert!(!window.learn_ceiling_from_rejection("provider/other"));
        assert_eq!(window.snapshot().learned_ceiling_tokens, None);
    }

    #[test]
    fn restoring_a_window_drops_what_the_abandoned_one_observed() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());
        let ids = window.ids();
        window.record_accepted_input(MODEL, /*input_tokens*/ 50_000);
        window.restore(/*window_number*/ 0, ids);
        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, None);
    }

    #[test]
    fn a_window_that_closed_without_rejection_is_proven_for_the_next() {
        let mut window = AutoCompactWindow::new_with_ids(AutoCompactWindowIds::new_initial());

        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, None);

        window.record_accepted_input(MODEL, /*input_tokens*/ 89_000);
        assert_eq!(window.snapshot().proven_total_tokens, None);
        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, Some(89_000));

        // A shorter window does not lower what was proven; a longer one raises it.
        window.record_accepted_input(MODEL, /*input_tokens*/ 40_000);
        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, Some(89_000));
        window.record_accepted_input(MODEL, /*input_tokens*/ 111_000);
        window.advance();
        assert_eq!(window.snapshot().proven_total_tokens, Some(111_000));
    }
}
