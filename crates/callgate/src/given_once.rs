//! The answers of an ended stored run that may be given once.
//!
//! A sweep ends a run while nobody asks for it, and keeps the end's answer
//! on the run's row. A refusal kept so is given once: the first asker takes
//! it and the row goes, so the same script sent again starts a new run, and
//! every later asker gets the answer from the journal (ruling 2 on #291's
//! merge of #417). That is right only for an answer the journal can give
//! again (item 1 of the architect's read of #466 at `1564b28a`): any other,
//! such as `unknown_outcome` or `journal_error`, would be followed by "there
//! is no such run", for a run that may have sent a call.
//!
//! So the two are one type. [`Rebuilt`] is an answer the journal can give
//! again: its field is private, and it is made only here, for a request
//! with no approval row or a request's refusal. The journal's reader
//! (`script::ended_answer_in`) returns it, and
//! [`Kept::again`](crate::suspend::Kept::again), the only way to keep an
//! answer to be given once, takes nothing else.

use callgate_mcp::error_result;
use callgate_proto::errors::ModelError;
use rmcp::model::CallToolResult;

use crate::script::{Refusal, call_refused, plan_wait_refused, run_refused};
use crate::suspend::request_missing;

/// An ended run's answer that its journal can give again.
#[derive(Debug, Clone)]
pub(crate) struct Rebuilt(ModelError);

/// What a refused run was stored waiting for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitedFor {
    /// Its plan (#397): the script was not run.
    Plan,
    /// The one call of a one-call run (#390).
    Call,
    /// A script's one call, or `several` of one batch.
    Script { several: bool },
}

impl Rebuilt {
    /// `journal_error`, cause `request_missing`: a request of run `run_id`
    /// has no approval row (#462).
    pub(crate) fn missing(run_id: &str) -> Self {
        Self(request_missing(run_id))
    }

    /// `approval_denied` or `approval_expired`: request `approval_id`
    /// refused run `run_id`.
    pub(crate) fn refused(
        run_id: &str,
        approval_id: &str,
        refusal: Refusal,
        waited: WaitedFor,
    ) -> Self {
        Self(match waited {
            WaitedFor::Plan => plan_wait_refused(run_id, approval_id, refusal),
            WaitedFor::Call => call_refused(run_id, approval_id, refusal),
            WaitedFor::Script { several } => run_refused(run_id, approval_id, refusal, several),
        })
    }

    /// The error it answers with.
    pub(crate) fn error(&self) -> &ModelError {
        &self.0
    }

    /// The answer.
    pub(crate) fn answer(&self) -> CallToolResult {
        error_result(&self.0)
    }
}
