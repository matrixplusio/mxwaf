//! Keeps one inspection alive between the request and the response.
//!
//! The engine's [`ResponseInspection`] borrows the rule set, the policy and
//! the request. Envoy calls the filter back for the response long after the
//! call that inspected the request has returned, so the borrowed things and
//! the borrower have to live in the same value. This is the only `unsafe` in
//! the crate.
#![allow(unsafe_code)]

use std::sync::Arc;

use mxwaf_engine::{Deadline, Decision, Request, Response, ResponseInspection};

use crate::config::{RoutePolicy, Shared};

/// A request that has been decided, waiting for its response.
pub(crate) struct Pending {
    /// Borrows from `request`, `shared` and `route`; taken or dropped
    /// before any of them.
    inspection: Option<ResponseInspection<'static>>,
    /// Owned. A raw pointer rather than a `Box`, because moving a `Box`
    /// asserts unique access to what the inspection still borrows.
    request: *mut Request,
    shared: Arc<Shared>,
    route: Arc<RoutePolicy>,
}

impl Pending {
    /// Runs the request phases.
    pub(crate) fn start(
        shared: Arc<Shared>,
        route: Arc<RoutePolicy>,
        request: Request,
    ) -> (Decision, Self) {
        let mut pending = Self {
            inspection: None,
            request: Box::into_raw(Box::new(request)),
            shared,
            route,
        };
        // SAFETY: the three references outlive every use of the inspection
        // they are handed to. `request` is a heap allocation freed only in
        // `drop`, after the inspection is gone, and nothing else reads or
        // writes it. `waf` and `policy` sit inside the two `Arc`s this value
        // holds for as long as it lives (`waf` behind one more, which the
        // first keeps alive), and are never mutated. Moving
        // `Pending` moves none of the three.
        let (waf, policy, request, max_inspect) = unsafe {
            let shared: *const Shared = Arc::as_ptr(&pending.shared);
            let route: *const RoutePolicy = Arc::as_ptr(&pending.route);
            (
                &(*shared).waf,
                &(*route).policy,
                &*pending.request,
                (*route).max_inspect,
            )
        };
        // The deadline starts now, as the detection work does.
        let (decision, inspection) = waf
            .begin_within(request, policy, Deadline::after(max_inspect))
            .request();
        pending.inspection = Some(inspection);
        (decision, pending)
    }

    /// Lets the request body go once the request is decided, where no rule of
    /// the response or logging phases reads it
    /// (`RuleSet::reads_request_body_late`): the inspection moves onto the
    /// same request without its body, and the body and what was parsed from
    /// it are freed. `false`, and nothing changed, where the rules still need
    /// it.
    pub(crate) fn release_body(&mut self) -> bool {
        let Some(inspection) = self.inspection.as_mut() else {
            return false;
        };
        // SAFETY: `self.request` is the allocation `start` made, alive until
        // `drop`; only shared references to it are taken here.
        let lean = Box::into_raw(Box::new(unsafe { &*self.request }.without_body()));
        // SAFETY: `lean` is a fresh heap allocation, freed only below (when
        // refused) or in `drop`, after the inspection is gone; nothing else
        // reads or writes it.
        if !inspection.release_request_body(unsafe { &*lean }) {
            // SAFETY: refused, the inspection kept no reference to `lean`.
            drop(unsafe { Box::from_raw(lean) });
            return false;
        }
        // Taken: the inspection holds no reference to the old request any
        // more (the engine moved every one onto `lean`), so it can go.
        let old = std::mem::replace(&mut self.request, lean);
        // SAFETY: from `Box::into_raw` in `start`, freed nowhere else, and no
        // longer borrowed.
        drop(unsafe { Box::from_raw(old) });
        true
    }

    /// Runs the response and logging phases.
    pub(crate) fn finish(mut self, response: &Response) -> Decision {
        // Always present: `start` is the only constructor and sets it.
        match self.inspection.take() {
            Some(inspection) => inspection.response(response),
            None => unreachable!("an inspection is finished once"),
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.inspection = None;
        // SAFETY: the pointer came from `Box::into_raw` in `start`, is freed
        // nowhere else, and the only borrower was dropped on the line above.
        drop(unsafe { Box::from_raw(self.request) });
    }
}
