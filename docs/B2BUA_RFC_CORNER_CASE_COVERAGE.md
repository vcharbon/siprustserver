# B2BUA RFC Corner-Case Coverage Matrix

The corner cases of the SIP RFCs where correct **back-to-back UA** behaviour is
non-obvious, each with the test that proves it or the test still to write. The
❌ rows are the test backlog. `b2bua-harness`'s `coverage_doc` test fails when a
✅ or 🟡 row names a test that does not exist, so a row keeps its seven cells.

A B2BUA = **UAS on the A-leg + UAC on the B-leg**, terminating two independent
transactions/dialogs and bridging them. "Regenerate" = mint a fresh value on the
outgoing leg; "absorb" = consume locally, do not forward. Most B2BUA-specific
bugs are *one leg's identity/numbering/SDP leaking onto the other leg*.

## RFCs in scope (by reference weight in the tree)

| RFC | Topic | B2BUA relevance |
|-----|-------|-----------------|
| 3261 | Core SIP | Transactions, dialogs, CANCEL, ACK, BYE, routing — foundation |
| 3262 | 100rel / PRACK | Reliable provisionals, per-leg RSeq/RAck |
| 3264 | Offer/Answer model | Per-leg O/A state machine, SDP bridging |
| 3311 | UPDATE | Early-dialog media change, refresh |
| 3515 / 5589 | REFER / call control | Blind & attended transfer |
| 3891 | Replaces | Attended transfer dialog match |
| 6665 / 3265 | Events / SUBSCRIBE-NOTIFY | REFER implicit subscription |
| 3326 | Reason header | Cross-leg teardown cause propagation |
| 6086 | INFO & Info Packages | In-dialog INFO relay, Recv-Info sets, 469 |
| 4028 | Session Timers | Session-Expires/Min-SE/refresh keepalive |
| 4566 | SDP | Body parsing/validation for bridging |
| 3550/3551/5761/5009/4733 | RTP/RTCP/mux/early-media/DTMF | Media bridging (signalling-only today) |
| 3581 | rport | Symmetric response routing |
| 3263 | Locating servers | DNS NAPTR/SRV B-leg failover |
| 3325/6442 | PAI / Geolocation | Identity trust-boundary handling |
| 4475 | Torture | Parser robustness |

## Legend

- ✅ **Covered** — an explicit test asserts this behaviour.
- 🟡 **Partial** — exercised implicitly, at a different layer (e.g. `sip-txn`
  rather than dual-leg B2BUA), or only one side of the case is tested.
- ❌ **Gap** — no test; add one.
- ⛔ **Non-goal** — outside the B2BUA's scope on purpose (see Deliberate non-goals); no test
  is owed.

Severity = operational risk if the behaviour is wrong.

---

## RFC 3261 — Core (transactions, ACK, CANCEL, dialogs, routing)

### Transaction state machines & retransmission

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| INV-TXN-1 | 17.1.1 | Dup A-leg INVITE before answer | Server txn absorbs dup; no 2nd B-leg | high | 🟡 | sip-txn `duplicate_request_retransmits_cached_response`; add B2BUA `dup_invite_aleg_absorbed_no_second_bleg` |
| INV-TXN-2 | 17.1.1.2 | B-leg INVITE no response → Timer A | UAC retransmits doubling to T2 | high | ✅ | sip-txn `client_retransmits_on_timer_a_cadence` |
| INV-TXN-3 | 17.1.1.2 | B-leg INVITE → Timer B (64·T1) | Txn fails → A-leg 408 + teardown | high | 🟡 | sip-txn `timer_b_emits_timeout_event`; add B2BUA `bleg_timerB_yields_aleg_408_and_teardown` |
| INV-TXN-4 | 17.1.1.2 | Response stops Timer A | First response halts retransmit | med | ✅ | sip-txn `provisional_response_stops_retransmit` |
| INV-TXN-5 | 17.1.1.2 | Non-2xx → Timer D absorb | Completed absorbs retransmitted final | med | ✅ | sip-txn `non_2xx_invite_final_absorbs_retransmits_for_timer_d` |
| INV-TXN-6 | 17.1.1.2, 9.1 | B-leg INVITE draws no response at all, not even a 100 | The TU gives up on the leg at the first-response deadline (5 s default, ADR-0044), before Timer B, while the transaction's Timer A ladder runs on; no CANCEL to the silent hop; the failure reads as a response timeout | high | ✅ | sip-txn `the_first_response_deadline_tells_the_tu_while_timer_a_runs_to_timer_b`; b2bua-harness `decision_context::b_leg_that_draws_nothing_fails_at_the_first_response_bound_as_response` |
| INV-100-1 | 17.2.1 | Slow first response on A-leg | Send 100 Trying locally (≤T1) | med | ✅ | sip-txn `absorbs_100_for_its_own_invite` |
| INV-100-2 | 8.1.1.7 | B-leg 100 Trying | Absorbed, not mapped to A-leg | low | 🟡 | sip-txn `absorbs_100_for_its_own_invite` (the b-leg client transaction takes it; the rules never see it); add B2BUA `bleg_100_not_forwarded` |
| NIT-1 | 17.1.2.2 | B-leg BYE/OPTIONS no reply → Timer E | Non-INVITE retransmit to T2 | high | ✅ | sip-txn `non_invite_timer_e_resets_to_t2_on_a_proceeding_fire` |
| NIT-2 | 17.1.2.2 | B-leg non-INVITE → Timer F | Give up request, still tear down | high | 🟡 | bye_no_200_reap covers wedged BYE; add `bleg_bye_timerF_timeout_still_tears_down` |
| NIT-3 | 17.2.2 | A-leg BYE retransmit → Timer J | Absorb; one B-leg BYE only | high | ✅ | sip-txn `cancel_txns_for_call_spares_server_timer_j_absorption` |
| NIT-4 | 17.1.2.2 | Repeated final to our BYE/INFO → Timer K | Absorbed for T4, one final to the TU | med | ✅ | sip-txn `the_200_to_a_retransmitted_bye_is_absorbed_until_t4` |
| RTX-4 | 17 | Terminal state releases all leg timers | CancelAll physically frees queue slots | high | ✅ | b2bua `cancel_physically_reclaims_the_queue_slot`, rules `invariants_append_cleanup_on_terminated` |
| RTX-5 | 13.3.1.4 | 2xx resend exhausted, no ACK | Give up → BYE, release both legs | high | ✅ | unacked_2xx_reap `unacked_2xx_is_retransmitted_then_byes_both_legs` |
| RTX-6 | 13.3.1.4; 6026 §8 | 2xx to an INVITE or re-INVITE un-ACKed past T1 | Re-sent at T1 doubling to T2 until the ACK, a BYE on the dialog, or 64·T1; on any transport (the stack's SIP transport is UDP only) | high | ✅ | rfc-audit `uas-2xx-retransmitted-until-ack` (advisory for simulated parties, gating the SUT at its own lane); unacked_2xx_retransmit_is_faithful, response_destination `every_2xx_repeat_reaches_the_callers_socket` |
| RTX-7 | 17.1.1.2; 17.1.2.2; 6026 §7.2 | B-leg request answered, its final processed | No copy of the request leaves after it: an INVITE's after the UAC's ACK of the final, any other T1 after the final or after a later request | high | ✅ | rfc-audit `request-copy-after-final` (gating every recorded UAC at its own lane, the copies its transaction layer re-sent included; a copy that may have crossed the final is never charged; a non-INVITE copy is judged only where the stream was recorded at the UAC's own socket, so a capture judges INVITE copies alone) |

### ACK handling (the 2xx vs non-2xx split)

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| ACK-1 | 17.1.1.3 | B-leg non-2xx → ACK | B2BUA generates ACK, same branch (part of INVITE txn) | high | ✅ | sip-txn `client_auto_acks_non_2xx_final` |
| ACK-2 | 13.2.2.4 | B-leg 2xx → ACK | New branch, separate txn, dialog target | high | 🟡 | sip-txn `an_answered_invite_absorbs_a_late_copy_until_timer_l`, generators ACK-2xx; add B2BUA `bleg_2xx_ack_new_branch_separate_txn` |
| ACK-3 | 13.3.1.4 | A-leg 2xx ACK arrives | Absorb, stop 2xx resend, not forwarded | high | ✅ | sip-txn `an_answered_invite_absorbs_a_late_copy_until_timer_l` + `self_release_fires...` |
| ACK-4 | 13.3.1.4 | A-leg 2xx, ACK never arrives | Retransmit 2xx then BYE | high | ✅ | unacked_2xx_reap `unacked_2xx_is_retransmitted_then_byes_both_legs`, unacked_reinvite_2xx_reap |
| ACK-5 | 13.2.2.4 | A-leg ACK carries SDP (delayed-offer answer) | Honour body, map to B-leg | med | ✅ | reinvite `alice_reinvite`, fake_prack `delayed_offer_fallback` |
| ACK-6 | 17.1.1.2 | Retransmit non-2xx after ACK | Resend same ACK (Timer D) | med | ✅ | sip-txn `non_2xx_invite_final_absorbs_retransmits_for_timer_d` |
| ACK-7 | 13.2.2.4 | Orphan/mismatched ACK | Absorb silently, no phantom dialog | med | 🟡 | sip-txn `ack_for_non_2xx_is_absorbed`; add explicit orphan-ACK case |
| ACK-8 | 13.2.2.4, 15 | BYE arrives while a 2xx on either leg awaits its ACK | The callee's 2xx is ACKed before its BYE is answered or relayed; no BYE reaches the caller before her ACK of the 2xx she holds; her late ACK goes no further | high | ✅ | bye_reinvite_2xx_ack_cross `callee_byes_across_the_initial_2xx_draws_the_ack_and_the_caller_is_byed_after_hers`, `caller_byes_across_the_reinvite_2xx_and_the_callee_is_acked_before_the_bye` |
| ACK-9 | 13.2.2.4; 6026 §7.2 | A second fork's 2xx once the first fork's BYE is answered: the call still held, ending on that very answer, or failed over to another destination | One ACK on its own dialog (an offer in it answered rejecting every stream), one BYE, the same ACK to a repeat, nothing to A | high | ✅ | b2bua-harness `forked_2xx_after_first_fork_ended::*`; after the release, `two_xx_after_release::a_forked_2xx_after_release_is_acked_and_its_dialog_byed`; b2bua `owed::tests::a_forks_2xx_queued_behind_the_release_is_acked_and_byed`, `owed::tests::a_first_2xx_queued_behind_the_release_is_acked_and_byed`; sip-txn `accepted_client::a_2xx_handed_back_is_acked_and_byed_once_its_call_released_it`, `secured::late::a_2xx_handed_back_is_acknowledged_and_ended_with_the_peer_that_sent_it` |

### CANCEL & 487

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| CANCEL-1 | 9.1 | A-leg CANCEL while B-leg pending | 200 to CANCEL, 487 to A-INVITE, mint B-leg CANCEL | high | ✅ | sip-txn `cancel_sends_200_and_487_and_emits_cancelled` + cancel_during_slow_decision |
| CANCEL-2 | 9.2 | A-leg CANCEL after B-leg 2xx | After the caller's 2xx: the transaction layer answers 200 and the call stays up. Between the callee's 2xx and the caller's: no B-CANCEL, BYE the confirmed leg | high | 🟡 | b2bua-harness `cancel_after_answer_does_not_tear_down` (after the caller's 2xx); add `cancel_after_bleg_2xx_byes_confirmed_bleg` (the window before it) |
| CANCEL-3 | 9.2 | CANCEL for unknown txn | 481, never forward | med | ✅ | sip-txn `unmatched_cancel_is_handed_up_unanswered`; b2bua-harness `message_ring::a_stray_cancel_and_its_481_are_recorded` |
| CANCEL-4 | 9.1 | B-leg CANCEL before any 1xx | Defer CANCEL until provisional | high | ✅ | rfc-audit `cancel-after-1xx`; suppress_18x `failover_no_answer` |
| CANCEL-5 | 9.2 | CANCEL matching by branch | Matches INVITE server txn by top-Via | high | ✅ | proxy `cancel_after_a_minute...follows_the_invite`, generators CANCEL Via verbatim |
| CANCEL-6 | 9.1 | B-leg 2xx after B-leg CANCEL (glare) | 2xx wins: ACK then BYE, no leak | high | ✅ | cancel_crossed_by_late_answer `a_200_crossing_the_cancel_of_a_ringing_leg_is_acked_then_byed`, `a_200_crossing_the_cancel_of_a_trying_leg_is_acked_then_byed`; cancel_200_crossing `cancel_200_crossing_acks_then_byes_the_b_leg_and_releases_the_limiter` |
| CANCEL-7 | 9.1/16.10 | CANCEL Route echoes INVITE | Same Route set + B-leg branch | med | ✅ | rfc-audit `cancel-route-echoes-invite` |
| CANCEL-8 | 17.2.2, 9.2 | A-leg CANCEL copy, its 200 lost, past the INVITE's Timer I | On the node that answered it: the same 200 on the ADR-0063 schedule until 64·T1 after the CANCEL, never a 481. A copy reaching another node after a failover draws the stateless 481 (an HA residual) | low | ✅ | sip-txn `cancel_ladder::a_cancel_copied_past_timer_i_draws_its_200_until_64_t1`, `cancel_ladder::a_cancel_of_a_2xx_copied_past_timer_l_draws_its_200_until_64_t1`; b2bua-harness `cancel_answers_past_the_invite::a_cancel_re_sent_past_timer_i_draws_its_200_until_64_t1` |
| CANCEL-9 | 8.2.6.2, 9.2 | Stray CANCEL naming a To-tag never bound, inside Timer L of a final | 481 under its own To, never the dialog's tag | low | ✅ | sip-txn `to_tag_binding::a_stray_cancel_naming_its_own_tag_is_answered_under_it`; b2bua-harness `cancel_answers_past_the_invite::a_stray_cancel_naming_an_unknown_tag_draws_481_under_its_own_to` |
| CANCEL-10 | 16.6, 20 Table 2 | A-leg CANCEL carries `Allow` or an `Accept` family header, not applicable there | The minted CANCEL leaves them behind and carries `Reason`, `Supported` and vendor headers | low | ✅ | b2bua-harness `cancel_advertisement::an_advertisement_the_rfc_excludes_from_a_cancel_stays_behind` |
| 487-1 | 9.1 | A-INVITE terminated after CANCEL | 487, server txn drives Timer G/H | high | ✅ | sip-txn `cancel_sends_200_and_487...` |
| 487-3 | 9.1 | B-leg returns 487 | ACK it, map to A-leg | med | 🟡 | covered via failure relay; add explicit `bleg_487_acked_and_mapped` |
| 487-4 | 17.2.1 | Late decision authors a second A-leg final after the 487 | Drop it: one final per server txn (only same-status retransmits) | high | ✅ | rfc-audit `single-final-per-server-txn`; b2bua-harness `decision_lands_on_cancelled_call::route_decision_landing_after_the_callers_cancel_is_recorded_not_applied`, `no_answer_cancelled_call::no_answer_deadline_on_a_caller_cancelled_call_is_inert` |

### re-INVITE / glare

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| REINV-1 | 14.1 | re-INVITE forwarded per leg | Per-leg CSeq++/new branch, target preserved | high | ✅ | reinvite `alice_reinvite`/`bob_reinvite` |
| REINV-2 | 14.2 | Both legs re-INVITE (glare) | Incoming gets 491, no deadlock | high | ✅ | reinvite `crossing_reinvite_glare`; rfc-audit `concurrent-re-invite-500-or-491` |
| REINV-2b | 14.2, 20.33 | re-INVITE while the sender's earlier INVITE is open | no final yet: 500 with a 0–10 s `Retry-After`; 2xx un-ACKed: 491 with `glare_retry_after` when configured; crossing: 491, none | med | ✅ | reinvite_glare_retry_after; rfc-audit `concurrent-re-invite-500-or-491` |
| REINV-3 | 14.1, 20.33 | A leg refuses 491, or 500 with `Retry-After`, a re-INVITE the stack sent on its own (transfer realign, reroute realign, early-media resync) | relayed re-INVITE: the refusal goes back to its sender, who backs off; own one: sent again after 2.1–4 s on a leg the stack dialled, 10 ms–2 s on the caller's, or the `Retry-After` up to 10 s, at most 3 times, the step held meanwhile and INVITEs and UPDATE offers of either party refused 491; a 491's `Retry-After` is not read, a 500 without one is the answer; the last refusal takes the step's failure path (ADR-0075) | med | ✅ | b2bua-harness `reinvite_retry_transfer::the_targets_491_is_retried_after_the_owners_wait_and_the_transfer_merges`, `reinvite_retry_transfer::the_transferees_491_to_the_third_retry_rolls_the_transfer_back`, `reinvite_retry_transfer::the_lost_ack_answering_the_targets_offer_is_resent_and_the_retry_merges`, `reinvite_retry_reroute::the_callers_500_with_retry_after_is_retried_after_it_and_the_reroute_completes`, `reinvite_retry_promote::the_callers_491_to_the_third_retry_ends_the_call`, `reinvite_retry_promote::the_callees_update_offer_in_the_wait_draws_491_and_the_resync_completes`, `reinvite_retry_promote::the_callers_491_stating_a_retry_after_is_retried_after_the_14_1_wait`, `reinvite_retry_promote::a_late_copy_of_the_491_to_the_replaced_send_is_no_answer` |
| REINV-4 | 14.1 | Failed re-INVITE (4xx/5xx) | Keep prior session, don't drop call | high | ✅ | reinvite `failed_reinvite_keeps_dialog_state`, `reinvite_18x_then_488_keeps_call`; fake_prack `update_codec_mismatch` (UPDATE) |

### BYE & in-dialog routing

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| BYE-1 | 15.1 | A-leg BYE | 200 to A, mint B-leg BYE, tear both | high | ✅ | basic_call, rules `in_dialog_bye_selects_relay_bye` |
| BYE-2 | 15.1.2 | BYE unknown dialog | 481 | high | ✅ | orphan_reject_no_leak; rfc-audit `unknown-dialog-481` (advisory for a 2xx to the caller's first BYE on the early dialog her own CANCEL ended, its To tag issued on a 1xx, §12.2.2; any answer but 481 to a BYE with no To tag gates, stricter than the SHOULD); after the call's release: bye_on_an_ended_early_dialog `caller_bye_after_the_rejected_call_is_released_draws_481` |
| BYE-3 | 15 | BYE on early dialog | Use CANCEL not BYE | med | ✅ | rfc-audit `no-bye-outside-or-early-dialog` |
| BYE-4 | 12.2 | Simultaneous double BYE | Idempotent teardown | high | 🟡 | reaper covers wedge; add `simultaneous_double_bye_idempotent` |
| BYE-5 | 12.2 | In-dialog request per-leg routing | Uses leg's remote target + route set | high | ✅ | b2bua-core `confirm_dialog_captures_b_leg_route_set...`, relay tests |
| BYE-5a | 12.2.1.2, 12.2.2; RFC 3311 §5.1; RFC 6141 §4.6-4.7 | A re-INVITE or UPDATE (confirmed or early dialog) names a new Contact, or its 2xx does | The leg's remote target moves to the refresh's Contact when the stack sends it a reliable 1xx or 2xx, never on an unreliable 1xx or an error final; to the Contact of the reliable 1xx or 2xx the stack takes to its own or a relayed refresh; the ACK and every later request on that dialog name it, and an own request sent again after a refusal for now leaves for it, except behind a strict first route, where the resend leaves as it first did; another caller-facing dialog of the INVITE keeps the INVITE's Contact | high | ✅ | b2bua-harness `target_refresh::*` (both directions, re-INVITE and UPDATE, early UPDATE, refused 488), `target_refresh_unreliable_provisional::*`, `target_refresh_forked_caller::*`, `target_refresh_own_reinvite::the_caller_2xx_to_an_own_reinvite_moves_the_target_of_the_caller_leg`, `target_refresh_reliable_provisional::a_reliable_183_to_a_reinvite_moves_the_target_of_both_legs`, `target_refresh_retried_reinvite::*`, `target_refresh_retried_reinvite_destination::*`; call `pending_targets::*`; b2bua `reclaim::tests::union_target::*` |
| BYE-6 | 12.2.1.1 | Per-leg CSeq monotonic | Each leg own CSeq counter | med | ✅ | rfc-audit `cseq` rules, generators |
| BYE-6a | 12.2.1.1 | Callee's requests on its early dialog, then after the 2xx (forked callee included) | Relayed contiguously: confirmation keeps the callee's own sequence, per fork | high | ✅ | b2bua-harness `peer_cseq_across_confirmation::callee_requests_after_the_answer_continue_its_early_sequence`, `the_callee_sequence_is_its_own_across_a_reinvite_answer`, `the_confirmed_fork_keeps_its_own_early_sequence`; the caller direction is guarded by `caller_requests_after_the_answer_continue_its_early_sequence` |
| BYE-6b | 12.2.2 | In-dialog request with a CSeq below its dialog's last | 500, not relayed; measured per callee fork and per caller-facing early dialog | med | ✅ | b2bua-harness `peer_cseq_across_confirmation::*_out_of_order`, `*_measured_against_*`; `caller_facing_early_dialogs::the_caller_is_measured_per_caller_facing_dialog`, `an_out_of_order_caller_request_is_answered_500`, `a_service_tag_beside_a_shown_one_moves_no_other_sequence`; a confirmed callee leg's request from a fork the answer abandoned draws 481 (`a_losing_fork_request_after_the_answer_names_no_dialog`) |
| BYE-6c | 12.1.2, 12.2.1.1 | Forked callee's early requests toward the caller | Each rides its own fork's caller-facing dialog (tag and CSeq); the answered one keeps its sequence | high | ✅ | b2bua-harness `caller_facing_early_dialogs::a_forked_callee_request_rides_its_own_caller_facing_dialog`; the caller's late final in a retired dialog reaches its own fork (`a_late_answer_in_a_retired_dialog_reaches_its_own_originator`) |
| BYE-7 | 15.1.1 | BYE mid B-leg re-INVITE | Abort in-flight re-INVITE, BYE | med | 🟡 | refer a-bye-during-realign analogue; add `bye_during_reinvite_aborts_reinvite` |
| BYE-8 | 16.6, 20.11 | A/B BYE carries a body | The minted BYE carries the body verbatim with its Content-Type and descriptors (Content-Disposition, MIME-Version, Content-Transfer-Encoding); a minted CANCEL carries no body and no descriptor | med | ✅ | teardown_header_relay `a_releasing_*_body_rides_*`, `a_minted_cancel_carries_no_body_descriptor` |

### INFO (RFC 6086)

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| INFO-1 | 6086 §4.2.1 | INFO with no To tag | Sent only inside an invite dialog usage; a tagless one draws 481, never relayed | med | ✅ | rfc-audit `info-inside-dialog`; tagless_request_on_a_live_call |
| INFO-2 | 6086 §4.2.2 | 469 to an INFO | Carries a Recv-Info, empty for no package; a relayed 469 charges its writer | med | ✅ | rfc-audit `bad-info-package-recv-info` |
| INFO-3 | 6086 §4.2.2, §5.2 | INFO naming a package the taker's latest settled Recv-Info does not list | 469, never a 2xx; a relay that passed the far answer back is not charged | med | ✅ | rfc-audit `undeclared-info-package-469` |

### Per-leg identity / Via / Max-Forwards (the load-bearing B2BUA invariants)

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| ID-1 | 12.1.1 | Independent tags per leg | A To-tag & B From-tag minted independently | high | 🟡 | implicit in basic_call; add explicit `tags_independent_per_leg` |
| ID-2 | 8.1.1.4 | New Call-ID on B-leg | Never reuse A-leg Call-ID | high | 🟡 | implicit in basic_call; add `bleg_new_callid` |
| ID-3 | 8.1.1.5 | Independent CSeq spaces | A CSeq must not leak to B | high | 🟡 | rfc-audit cseq per-dialog; add `cseq_independent_per_leg` |
| ID-4 | 8.1.1.2 | B-leg initial INVITE tagless To | No A To-tag copied into B initial | high | ✅ | rfc-audit `no-to-tag-on-initial-request` |
| VIA-1 | 8.1.1.7 | Own Via/branch per leg | Fresh z9hG4bK per outgoing request | high | ✅ | sip-txn `branch_has_magic_cookie_and_is_unique`, stack_identity |
| VIA-3 | 8.1.1.5 | Max-Forwards reset to 70 | B2BUA originates, not decrements | med | 🟡 | proxy decrements; add B2BUA `bleg_maxforwards_reset_70` |
| HDR-2 | 20.5 | **Contact rewritten to B2BUA per leg** | Far-end Contact never passed through | high | 🟡 | implicit (in-dialog returns to B2BUA works); add explicit `contact_rewritten_to_b2bua_per_leg` |
| HDR-5 | 12.1.1 | Record-Route not cross-leg leaked | Each leg's RR is leg-local | high | ✅ | b2bua-core `confirm_dialog_*record_route*` |
| HDR-7 | 8.1.1.8; RFC 3311 Table 1; RFC 6665 §3.2 | Contact on dialog-forming and target-refresh requests | INVITE, re-INVITE, UPDATE, SUBSCRIBE and a tagged NOTIFY carry the B2BUA's Contact | high | ✅ | rfc-audit `contact-presence` (gating, every party), proxy_b2bua |
| HDR-8 | 12.1.1; RFC 3311 Table 1 | Contact on dialog-establishing and refresh responses | A tagged 1xx to the dialog-creating INVITE, a 2xx to an INVITE or re-INVITE, and a 2xx to an UPDATE carry the B2BUA's Contact; Table 2's `o` on an INVITE 1xx yields to §12.1.1's MUST for the one that creates an early dialog | high | ✅ | rfc-audit `contact-on-dialog-response` (gating, every party) |

### Routing edge cases, redirects, header policy, auth

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| RR-1 | 12/16.6 | B2BUA does NOT Record-Route | It's a UA, not a proxy | high | ✅ | rfc-audit `no-record-route-from-ua` (proxy RRs, B2BUA doesn't) |
| RR-4 | 16.6 | Strict-route first-hop swap | Apply strict-route shuffle on send | med | ✅ | rfc-audit `strict-route-shuffle-on-send`/`strict-route-rewrite-handled`, generators |
| RR-5 | 12.2.1.1/8.1.2 | Dialog behind a strict router (no `;lr`) | In-dialog requests sent to the strict route named in the Request-URI, target in the last Route | med | ✅ | b2bua-harness `in_dialog_request_uri_not_ours::strict_*`, rfc-audit `mid-dialog-wire-destination` |
| RR-6 | 12.2.2 | In-dialog request whose Request-URI an element rewrote (no `callRef`/`leg`) | Call and source leg found by dialog identity (index namespace names the side) | med | ✅ | b2bua-harness `in_dialog_request_uri_not_ours::rewrite_*` |
| LOOP-1 | 16.3 | B-leg target loops to B2BUA (self) | App-level loop guard (Via blind due to new Call-ID) | med | ❌ | add `b2bua_self_loop_detected` |
| MERGE-1 | 8.2.2.2 | Forked dup A-INVITE | 482 Loop Detected on 2nd copy | med | ✅ | `retry_on_an_ending_identity::a_merged_copy_of_a_ringing_calls_invite_is_answered_482` (a new CSeq is a new request: `a_retry_inside_the_challenged_calls_last_turn_is_routed_as_a_new_call`) |
| RDR-1 | 8.1.3.4 | B-leg returns 3xx | Follow redirect or map; don't leak B Contacts to A | high | 🟡 | numbering_plan B2BUA-emitted 302 only; add `bleg_3xx_followed_not_leaked_to_aleg` |
| RDR-2 | 8.1.3.4 | 3xx loop | Bounded redirect recursion | med | ❌ | add `redirect_recursion_bounded` |
| OOD-2 | 8.2.1/21.5.2 | Unknown method on a leg | 501 (a method the node recognises and does not serve: 405 + Allow) | med | ✅ | b2bua-harness `unknown_method_501::an_unknown_method_naming_no_call_draws_501`, `unknown_method_501::an_unknown_method_in_a_dialog_draws_501_and_the_call_goes_on`; rfc-audit `unknown-method-refused` admits 501 or 405 + Allow omitting it |
| HDR-1 | 8.2.2 | Unsupported Require/Proxy-Require | 420 + Unsupported, don't forward | high | ✅ | rfc-audit `unsupported-extension-420` |
| HDR-1a | 4412 §4.3 | `resource-priority` required of the B2BUA or the proxy | Served on the call's Resource-Priority, no 420 | high | ✅ | `required_resource_priority::*`, `rfc_proxy_compliance::a_proxy_require_of_resource_priority_is_forwarded`; an unknown value is taken at default priority, no 417 (§4.6.2) |
| HDR-3 | 20.5, 20.37 | Allow/Supported reflect B2BUA | Advertise own caps, not peer's | med | 🟡 | relayed lines lose unserved methods and withheld tags: `served_advertisement::a_relayed_invite_and_its_2xx_name_only_what_the_stack_serves`, `served_advertisement::a_relayed_in_dialog_request_and_its_final_name_only_what_the_stack_serves`; a tag neither withheld nor understood still rides (ADR-0083) |
| AUTH-1 | 22.1 | B-leg 401/407 to the initial INVITE | Answer locally with creds or map; don't leak nonce | high | ⛔ | non-goal: auth challenge / relay |
| AUTH-5 | 21.4.2/21.4.8/21.4.4 | Peer 401/407 to an in-dialog request | The challenge stays behind; the final relayed without it leaves as 403 | med | ✅ | `in_dialog_challenge_relay::*`, rfc-audit `challenge-carries-authenticate` |
| AUTH-2 | 22.2 | B2BUA challenges A-leg | Validate credentialed retry before B-leg | med | ⛔ | non-goal: auth challenge / relay |
| AUTH-3 | 22.3 | Auth retry CSeq++ | Increment per leg | high | ⛔ | non-goal: auth challenge / relay |
| AUTH-4 | 22.1 | Repeated 401 | Bounded retries | med | ⛔ | non-goal: auth challenge / relay |

---

## RFC 3262 / 3264 / 3311 — Offer/Answer, 100rel, UPDATE

### Offer/answer placement & legality

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| OA-PLACE-1 | 3264 §5 | Offer in INVITE / answer in 2xx | Own O/A per leg | high | ✅ | basic_call, sdp_answer |
| OA-PLACE-2 | 3264 §5 | Delayed offer (offer in 2xx / answer in ACK) | Form 2xx offer, consume ACK answer | high | ✅ | reinvite `alice_reinvite`, fake_prack `delayed_offer_fallback`, suppress_18x `failover_no_answer` |
| OA-PLACE-3 | 3262 §5 | Offerless INVITE + reliable 1xx → offer in rel-1xx | First reliable provisional carries offer | high | ✅ | sdp_later_response_offerless (the callee's reliable offer relayed as written, the caller's PRACK answer relayed as written) |
| OA-PLACE-4 | 3262 §5 | Offer in reliable 1xx → answer in PRACK | Answer rides PRACK | high | ✅ | prack, fake_prack; rfc-audit `prack-answers-1xx-offer` |
| OA-PLACE-5 | 3262 §5 | Offer in PRACK → answer in 2xx-of-PRACK | Answer in PRACK 2xx | high | 🟡 | rfc-audit `prack-2xx-or-481`; relayed: `an_update_offer_crossing_a_relayed_prack_offer_draws_491`; the stack's own answer laid on the offer: `an_own_answer_to_a_prack_offer_is_laid_on_that_offer` (unit; no shipped rule answers a PRACK with a description); a PRACK offer the stack takes reaches no other leg, nor the dialog the next destination answers in: `a_prack_offer_answered_here_is_unknown_in_the_next_destinations_dialog`; one past the description bound, rejected in the 200 of a call that ends: `a_prack_offering_past_a_bound_is_answered_in_its_200_and_the_setup_ends` |
| OA-ANSWER-UNREL-1 | 3262 §5 | Answer in unreliable 18x | Answers nothing; the 2xx carries the answer | high | ✅ | `a_bodiless_200_to_the_initial_invite_carries_the_answer_of_the_reliable_183`, `the_200_carries_the_answering_forks_answer`; rfc-audit `final-2xx-answers-the-offer` |
| OA-NO-PENDING-1 | 3264 §4 | New offer while one outstanding (same leg) | Queue until answered | high | ✅ | rfc-audit `no-new-offer-while-offer-pending` (gates the system under test) |
| OA-EMPTY-2XX-1 | 3264 §5 | 2xx to offered INVITE has empty body | Must answer, unless the answer was shown reliably | high | 🟡 | sdp_answer NoAliceSdp; add wire-level assert for an answer given nowhere; given in a reliable 1xx: `a_bodiless_200_to_the_callers_reinvite_carries_the_answer_of_the_reliable_183`, `a_bodiless_200_stays_so_where_she_acknowledged_the_answer`; rfc-audit `final-2xx-answers-the-offer` |
| OA-FORMAT-1 | 4867 §8.3.1, 6184 §8.2.2 | An answer the stack composes: AMR of disjoint mode sets, H.264 of another packetization mode, both stated | Not a common format: the next one, else the stream rejected | med | ✅ | sdp_answer_exclusions |

### 100rel negotiation & PRACK mechanics

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| REL-NEG-1 | 3262 §3 | `Require:100rel` on INVITE | Reliable 1xx or 420 | high | ✅ | rfc-audit `require-reliable-1xx-on-require` |
| REL-NEG-3 | 3262 §4 | 100rel chosen on one leg only | Drive PRACK per leg, asymmetric ok | high | ✅ | fake_prack/suppress_18x (B2BUA PRACKs bob, downgrades A) |
| REL-NEG-4 | 3262 §3 | 100 Trying must not be reliable | Never stamp 100rel on 100 | med | ✅ | rfc-audit `reliable-1xx-headers` |
| RSEQ-MONO-1 | 3262 §3 | RSeq +1 per leg, own space | Per-leg RSeq increment | high | ✅ | rfc-audit `non-contiguous-rseq` |
| RSEQ-MAP-1 | 3262 §3/4 | RSeq re-minted across legs | A-leg RSeq unrelated to B-leg | high | ❌ | add cross-leg `rseq_reminted_across_legs` (audit is per-slice blind) |
| RACK-MAP-1 | 3262 §7.2 | RAck triple translated across legs | Per-leg (RSeq,CSeq,INVITE) | high | 🟡 | prack_forking rewrites RAck CSeq; add explicit cross-leg assert |
| PRACK-RESP-1 | 3262 §3 | PRACK match→2xx, no match→481 | UAS semantics | high | ✅ | rfc-audit `prack-2xx-or-481` |
| PRACK-SERIAL-1 | 3262 §3 | 2nd reliable 1xx before 1st PRACKed | Serialize on PRACK | high | ✅ | rfc-audit `no-overlapping-reliable-provisionals` |
| PRACK-RTX-1 | 3262 §4 | Dup reliable 1xx (same RSeq) | No duplicate PRACK | med | ✅ | reliable_provisional_repeat_prack `a_repeat_of_a_stack_pracked_provisional_draws_no_second_prack`, `a_repeat_behind_the_18x_mask_draws_no_second_prack` |
| PRACK-RTX-2 | 3262 §3 | Retransmitted PRACK after 2xx | Resend cached 2xx, no re-process | med | ❌ | add `prack_rtx_absorbed` |
| PRACK-LATE-1 | 3262 §3 | PRACK after INVITE final | 2xx on a match, 481 without | med | ✅ | rfc-audit `prack-2xx-or-481` |
| PRACK-FAIL-1 | 3261 §13.2.2.3, 3262 §4 | A 3xx–6xx final to the dialling INVITE over an unPRACKed reliable 1xx | No PRACK toward the callee once the final ended the early dialog; a re-INVITE's failure and a 2xx keep their PRACK | high | ✅ | b2bua-harness `no_prack_after_invite_failure::a_rejection_over_an_unpracked_reliable_183_draws_no_prack`; rfc-audit `prack-after-invite-failure` |
| DELAY-2XX-1 | 3262 §3 | Un-PRACKed reliable 1xx with SDP | Delay 2xx until PRACK lands | high | ✅ | rfc-audit `delay-2xx-on-unacked-reliable-1xx-with-sdp` |

### Forking & early media

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| PRACK-FORK-1 | 3262 §3 | Multiple early dialogs, per-dialog RSeq | Track RSeq per remote tag, PRACK each | high | ✅ | prack_forking `two_early_dialogs` |
| PRACK-FORK-3 | 3262 §4 | RSeq per-dialog not global | RSeq=1 from fork B in-order despite fork A | high | 🟡 | prack_forking covers two dialogs; add explicit concurrent-RSeq assert |
| PRACK-FORK-4 | 3264 §5 | Collapse to single A-leg O/A | One consistent answer to A | high | ✅ | prack_forking / prack_update_forking (answer on chosen fork) |
| PRACK-FORK-5 | 3262 §4, 3261 §13.2.2.4 | A sibling fork's reliable 1xx reaches the B2BUA after another fork's 2xx: a new fork, one the answer retired, one opened behind a CANCEL the answer outran, or one a service tracked early | PRACKed once per RSeq on its own early dialog (an offer in it answered rejecting every stream, never again in its 2xx's ACK), nothing to A, the dialog retired (a tracked one stays early); none past 64·T1 of the answer or of the evidence proving it, none once its own 2xx was released | high | ✅ | b2bua-harness `prack_late_sibling_fork::*` (transparent, fake-prack, repeat, offer, the early fork's next RSeq, past the bound, after a crossed CANCEL, after its released 2xx, a 481 to the PRACK, while the call ends, before the caller's ACK); b2bua-core `fork_straggler_rules::a_late_fork_a_service_tracked_is_pracked_when_it_rings_reliably`, `fork_straggler_rules::the_answer_the_evidence_proves_bounds_the_late_forks_early_dialogs`; sip-txn `accepted_client::an_accepted_transaction_hands_a_sibling_forks_reliable_1xx_up`, `accepted_client::after_release_a_sibling_forks_2xx_after_its_reliable_offer_is_acked_bare`, `accepted_client::after_release_a_sibling_forks_reliable_1xx_is_absorbed` |
| EARLY-MEDIA-1 | 3262 §5 | Reliable 183+SDP early media | Bridge to A-leg before 200 | high | ✅ | promote_pem suite, fake_prack |
| EARLY-MEDIA-2 | 3264 §8 | Early→final SDP change | Re-anchor without dropping media | med | ✅ | promote_pem `resync_sdp_changed`; a fork whose bodiless 200 follows its reliable answer: promote_pem_reliable_fork |
| EARLY-MEDIA-3 | 3261 §9.1, 3326 | Early media promoted to the caller's 200, the callee never answers | At his ring deadline, or his INVITE's bound: CANCEL to him, BYE stating 480 to her, no failover consult | high | ✅ | promote_pem_ring_deadline, promote_pem_invite_bound, promote_pem_cancelled_sibling |
| EARLY-MEDIA-4 | 3262 §5 | 183-SDP is the answer (not offer) | PRACK carries no body | high | ✅ | rfc-audit `prack-answers-1xx-offer` |
| EARLY-MEDIA-5 | 3261 §12.1.2, 3264 §8 | A media leg's early media, then the callee's answer | The media leg's early media rides a caller-facing early dialog of its own; the callee rings and answers under another tag, its 2xx confirming that dialog alone | high | ✅ | `announcement_happy_path`, media_leg_provisional suite |
| EARLY-MEDIA-6 | 3264 §8 | A second author's description on one caller-facing early dialog | Restated as the next version of the session the dialog carries | med | ✅ | `another_authors_opening_description_continues_the_early_dialogs_session` |
| EARLY-MEDIA-7 | 3261 §13.2.1, §12.1.2 | A destination described its session to the caller in a provisional, reliable or not, then failed or never answered; the next one answers without ringing, rings behind a mask, or is shown by a service under that same tag | The next destination's 2xx, its bare 180, or the service's 18x opens a caller-facing dialog of its own, where its description is the first; behind a provisional that described nothing the 2xx keeps the tag | high | ✅ | b2bua-harness `an_answer_behind_a_refused_destinations_description_opens_its_own_dialog`, `an_answer_behind_a_silent_destinations_description_opens_its_own_dialog`, `an_answer_behind_a_pracked_answer_opens_its_own_dialog`, `an_offer_behind_a_pracked_offer_opens_its_own_dialog`, `a_masked_ring_behind_a_description_opens_its_own_dialog`, `a_stated_tag_behind_a_description_opens_its_own_dialog`, `an_answer_behind_a_ring_that_described_nothing_keeps_its_tag`, `a_final_after_a_reroute_behind_a_reliable_answer_answers_in_a_dialog_of_its_own`, `a_final_after_a_reroute_behind_a_reliable_offer_offers_in_a_dialog_of_its_own`, `a_final_after_a_reroute_behind_an_offer_pracked_after_the_refusal_opens_its_own_dialog`, `a_rerouted_final_before_the_prack_of_a_reliable_offer_opens_its_own_dialog`; behind a takeover: b2bua-core `the_hold_of_a_leg_the_record_lacks_takes_the_fronting_tag_behind_anothers_description`, `the_hold_behind_a_masked_ring_names_the_tag_the_owner_answered_under` |
| SDP-VERSION-1 | 3264 §8 | Author states a version the far party never receives: an offer the stack refuses or answers itself, an answer to a re-INVITE of the stack's own, a description another fork or a failed leg took | What the far party receives continues what it last received: a repeat at the held version, a change at the next, and so for the author's later descriptions there, whatever exchange they ride; an author's own skip is relayed as written | med | ✅ | sdp_version_unseen and promote_resync_awaits_update suites, `a_version_the_caller_never_received_is_not_skipped_over`, `a_skipped_version_on_a_confirmed_dialog_is_restated_above_the_held_one`, `the_authors_unchanged_answer_after_a_restated_skip_keeps_the_held_version`, `an_authors_own_skip_leaves_as_written` |
| SDP-VERSION-2 | 3264 §8 | Stack-composed answer (every stream rejected) on a dialog the stack opened | Continues the stack's session there, next version | med | ✅ | `the_rejecting_answer_continues_the_session_the_stack_stated` |
| SDP-VERSION-3 | 3264 §8 | A party breaks its own `o=` continuity: a version below its last (an unreliable 18x preview, the 2xx back at its version), its last version over a changed description, another username or address under its sess-id | Never refused: restated on the far dialog, a repeat of what that party holds at its version, a change at the next, and every later description of the author restated there, its `o=` line only (each stream in its own slot; every other description left in its author's form), again a repeat at the held version or a change at the next, whatever exchange it rides and whatever version the author states; only the breaking party is charged | med | ✅ | b2bua-harness `sdp_origin_break::*`; b2bua-core `a_version_below_the_held_one_is_restated_above_it`, `the_authors_next_descriptions_after_a_break_stay_restated`, `the_authors_unchanged_answers_after_a_mended_break_keep_the_held_version`, `the_authors_raised_version_over_an_unchanged_answer_keeps_the_held_version`, `the_authors_unchanged_reoffer_after_a_mended_break_keeps_the_held_version`, `the_authors_changed_answer_in_the_same_exchange_after_a_mended_break_is_the_next_version`, `the_callees_unchanged_provisional_after_a_mended_break_keeps_the_held_version`, `the_decoded_call_keeps_the_dialog_restated_after_a_break`, `the_decoded_call_keeps_an_early_dialog_restated_after_a_break`, `a_broken_descriptions_streams_keep_their_own_slots`, `a_mended_break_leaves_every_description_in_its_authors_form` |

### UPDATE (RFC 3311) & glare

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| UPDATE-EARLY-1 | 3311 §5.1 | UPDATE in early dialog to change media | Process O/A, propagate to other leg; an offerless one relayed both ways after any tagged 1xx; a callee's offer before the caller PRACKed the reliable answer shown to her: 500 with `Retry-After`, never relayed | high | ✅ | prack_update_forking; b2bua-harness `early_offerless_update_relay::an_offerless_early_update_is_relayed_both_ways_after_an_unreliable_180`, `early_update_offer_before_the_callers_prack::a_callee_offer_before_the_callers_prack_draws_500_and_is_not_relayed`; rfc-audit `early-update-offer-after-reliable-answer` |
| UPDATE-ALLOWED-1 | 3311 §5 | UPDATE without peer `Allow: UPDATE` | Must not send; fall back to re-INVITE | high | ❌ | add `no_update_without_allow` |
| UPDATE-REJECT-1 | 3311 §5.2 | UPDATE offer can't be honoured | 488, session unchanged | high | ✅ | fake_prack `update_codec_mismatch` |
| UPDATE-OA-1 | 3311/3264 §8 | UPDATE O/A on established dialog | Full §8 rules, re-anchor | high | 🟡 | fake_prack `update_happy` (early); add established-dialog UPDATE |
| UPDATE-PENDING-1 | 3311 §5.2/3264 §4 | UPDATE offer while O/A outstanding | 491 over the stack's own unanswered offer, 500 over one it took and has not answered, or whose answer it showed the offerer in an ordinary provisional alone; never relayed. A bodyless UPDATE with nothing of the stack's pending on the dialog: 200 | high | ✅ | b2bua-harness `offer_across_an_unanswered_offer::an_update_offer_crossing_an_own_update_offer_draws_491`, `update_offer_pending::an_update_offer_while_the_offer_in_a_reliable_183_is_unanswered_is_refused_491`, `update_offer_over_an_unshown_answer::the_callees_offer_waits_for_the_callers_reinvite`, `offerless_update_without_relay_peer::an_offerless_update_during_a_pending_reroute_is_answered_200`, `promote_pem::in_dialog_rejection`; rfc-audit `update-offer-refused-while-offer-pending`, `no-new-offer-while-offer-pending`, `update-491-without-a-body` |
| GLARE-UPDATE-1 | 3311/3261 §14.2 | Both ends UPDATE/re-INVITE | Loser 491 + backoff, no deadlock | high | 🟡 | reinvite glare covers re-INVITE; add UPDATE-glare; rfc-audit `retry-after-491-backs-off` |
| GLARE-UPDATE-2 | 3311 §5.2 | UPDATE while the sender's previous UPDATE awaits its final (any body), or an offer while the sender's INVITE offer (re-INVITE or initial) has no final and no reliable provisional carried its answer | 500 with a 0–10 s `Retry-After`, never relayed; an offer after the sender CANCELled that INVITE, its relayed copy still open: 491; an offerless INVITE: relayed | med | ✅ | update_offer_pending, update_matrix, promote_pem; rfc-audit `update-offer-refused-while-offer-pending` |

### SDP bridging (RFC 3264 §6/§8, RFC 4566)

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| SDP-HOLD-1 | 3264 §6.1 | `a=sendonly` hold | Answer recvonly/inactive, translate cross-leg | high | ✅ | media sdp_negotiation, rfc-audit `answer-direction-matches-offer` |
| SDP-HOLD-3 | 3264 §8.4 | `c=0.0.0.0` non-zero port | Recognize hold, not reject | med | ✅ | media port-0 hold |
| SDP-MLINE-COUNT-1 | 3264 §6 | Answer m-line count = offer | Every answer leaves laid on the peer's offer: its m-lines, position by position, a stream the far side left out at port 0, one it added dropped; in a 2xx, a PRACK or an ACK, relayed, restated, the stack's own, on an early dialog of several, or to a replaced offer; a later response to an INVITE whose offer a reliable provisional answered, from the callee that answered, repeats byte for byte the far side of the last completed exchange on the caller's dialog, or carries no description once an offer left toward her after it, refused or open (3261 §13.2.1, RFC 6337 §3.1.1); the final to an offerless INVITE whose reliable offer the caller's PRACK answered repeats that offer, whatever its author states, and carries no description once an offer left toward her after it; an answer on an early dialog returns in the stream order the stack laid its offer in on that dialog; the stack's own answer to a PRACK offer is laid on it | high | ✅ | rfc-audit `answer-m-line-count-matches-offer`, `second-answer-repeats-the-first`, media, `a_final_repeating_the_pracked_offer_reaches_the_caller_as_that_offer`, `a_final_changing_the_session_reaches_the_caller_as_the_pracked_offer`, `a_reinvite_final_after_a_refused_offer_carries_no_description`, `an_early_answer_to_an_offer_laid_with_a_dropped_slot_returns_in_the_offers_order`, `an_own_answer_to_a_prack_offer_is_laid_on_that_offer`, `an_answer_reaches_the_offerer_stream_by_stream_where_the_streams_share_a_media_type`, `a_prack_answer_with_fewer_m_lines_reaches_the_offerer_with_them_rejected`, `an_answer_on_one_early_dialog_keeps_its_offers_m_lines_while_another_dialog_offers`, `a_final_after_an_early_update_reaches_the_caller_as_the_session_it_holds`, `a_final_changing_the_session_after_an_early_update_reaches_the_caller_unchanged`, `a_final_after_an_early_offer_the_caller_answered_repeats_that_offer`, `a_final_after_a_refused_early_offer_carries_no_description`, `a_final_crossed_by_the_answerers_open_offer_carries_no_description`, `a_final_crossed_by_an_offer_refused_after_it_carries_no_description`, `an_answer_to_an_unread_offer_keeps_every_m_line_its_answerer_wrote`, `a_final_after_a_reliable_answer_to_an_unread_offer_repeats_that_answer`, `a_version_spent_in_an_ignored_final_is_skipped_on_the_next_offer` |
| SDP-MLINE-ORDER-1 | 3264 §8 | Re-offer m-line count monotonic | Don't drop slots: a description shorter than what the peer holds leaves with the missing m-lines at port 0; a description that is no answer leaves with every m-line its author wrote, one the receiver never described after its own (§8.1); a refused offer adds, removes or changes no slot; an answer matching a shorter offer is the offerer's decrease | high | ✅ | rfc-audit `re-offer-m-line-count-monotonic`, `a_stream_of_the_callers_refused_update_is_gone`, `a_stream_a_refused_offer_changed_is_as_it_was`, `a_reoffer_dropping_an_m_line_reaches_the_far_party_with_it_rejected`, `a_reoffer_keeping_a_slot_the_far_party_dropped_reaches_it_with_the_slot`, `a_reoffer_reaches_a_destination_in_its_order_with_the_slots_it_never_described` |
| SDP-NOINTERSECT-1 | 3264 §6.1 | Empty codec intersection | Reject stream; all-reject → 488 | high | 🟡 | media `empty_codec_intersection_is_rejected` (unit); add call-level 488 |
| SDP-ANSWER-CODEC-1 | 3264 §6.1 | An answer keeps a stream live | On at least one media codec its offer listed, in a response, an ACK or a PRACK; a shared telephone-event, comfort noise, redundancy, FEC or retransmission format alone does not count | high | ✅ | rfc-audit `answer-shares-a-format` (gating, every party) |
| SDP-CANTBRIDGE-1 | 3264 §6 | Unbridgeable transport (e.g. SCTP) | Reject/488, never relay dead media | high | ❌ | add `unbridgeable_media_488` |
| SDP-PT-STABLE-1 | 3264 §8.3.2 | Re-offer rebinds dynamic PT | PT→codec map stable for session | med | ✅ | rfc-audit `payload-type-mapping-stable` |
| SDP-ORIGIN-1 | 3264 §8 | `o=` continuity per dialog (each forked dialog its own session; OPTIONS and failure-final bodies no step) | Same `o=` identity, version +1 (or unchanged when identical) | med | ✅ | rfc-audit `sdp-origin-continuity` (gating), sdp_diff |
| SDP-PARSE-1 | 3264 §5 | Malformed SDP | 488, don't relay invalid | med | ✅ | rfc-audit `sdp-body-parseable`, parser torture |
| SDP-BOUND-1 | 3261 §21.4.26, §13.2.2.4; 3262 §3, §4 | A description past 64 media sections, 1,024 lines or 2,048 bytes a line | An offering INVITE or UPDATE: 488 + `Warning`, nobody dialled, a call in progress unchanged; in a provisional, a 2xx, an ACK or a PRACK: the call ends, the message ACKed or PRACKed first | med | ✅ | b2bua-harness `description_bound::a_new_invite_offering_past_a_bound_is_refused_before_anyone_is_dialled`, `description_bound::an_offer_past_a_bound_inside_the_dialog_is_refused_and_the_call_goes_on`, `description_bound::a_2xx_answering_past_a_bound_ends_the_call`, `description_bound::a_provisional_past_a_bound_ends_the_setup` |

---

## RFC 3515 / 5589 / 3891 / 6665 / 3326 — Transfer & events

### REFER acceptance & scoping

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| REFER-ACCEPT-1 | 3515 §2.4.2 | In-dialog REFER on bridged B-leg | 202 + immediate NOTIFY | high | ✅ | refer_allow `refer_allow_happy` |
| REFER-ACCEPT-2 | 3515 §2.4.1 | Zero or ≥2 Refer-To | 400 Bad Request | high | 🟡 | rfc-audit `refer-one-refer-to` charges the REFER's sender; refer_reject `refer_unreadable_refer_to_rejected_400` (none → 400); the audit does not judge the 400 (no response-semantics rule); add `refer_two_refer_to_400` |
| REFER-ACCEPT-3 | 3515 §2 | REFER missing Contact | 400 | med | 🟡 | rfc-audit `contact-presence` charges the sender of a REFER outside a dialog; the 400 is parser-level only; add end-to-end |
| REFER-SCOPE-1 | 5589 §6 | Out-of-dialog REFER | 481 (don't create call) | high | ✅ | refer_reject `refer_out_of_dialog` |
| REFER-SCOPE-2 | 3515 §2.4.1 | REFER on A-leg | 501 | med | ✅ | refer_reject (a-leg reject) |
| REFER-SCOPE-3 | 3515 §2 | REFER on early/unconfirmed B-leg | Don't arm transfer; reject | med | ❌ | add `refer_on_early_b_leg_rejected` |
| REFER-SCOPE-4 | 3515 §2 | Retransmitted REFER (same CSeq) | Absorb, resend 202, no 2nd subscription | high | ❌ | add `refer_retransmit_absorbed` |

### Implicit subscription & NOTIFY

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| REFER-NOTIFY-1 | 3515 §2.4.4 | Immediate NOTIFY after 202 | active;expires, sipfrag 100 Trying | high | ✅ | refer_allow, refer_reject, `refer_subscription_state::the_first_notify_states_the_armed_subscription_duration` |
| REFER-NOTIFY-2 | 3515 §2.4.5, §2.4.7; 6665 §4.2.2 | Every NOTIFY sent or relayed | Event and Subscription-State stated, `expires` on active/pending, a `reason` on a terminated refer subscription, a refer sipfrag led by a Status-Line closed by CRLF; a relayed copy charges its writer | high | ✅ | rfc-audit `notify-event-and-state`, `subscription-state-expires`, `refer-terminated-reason`, `refer-notify-sipfrag` |
| REFER-NOTIFY-3 | 3515 §2.4.4 | C-leg 1xx → NOTIFY, dedupe repeats | active + 1xx sipfrag, dedupe | med | ✅ | refer_allow `c_multiple_18x` |
| REFER-NOTIFY-4 | 3515 §2.4.7 | Transfer success | terminated;reason=noresource, 200 sipfrag | high | ✅ | refer_full_transfer |
| REFER-NOTIFY-5 | 3515 §2.4.7 | Transfer target fails or never answers | terminated;reason=noresource + real failure sipfrag (408 on no answer) | high | ✅ | refer_allow `refer_allow_c486`, `refer_allow_c603`, `refer_subscription_state::a_target_that_never_answers_ends_the_subscription_noresource`, `refer_unanswered_target::a_silent_target_fails_the_transfer_at_the_first_response_deadline` |
| REFER-NOTIFY-6 | 6665 §4.1.3 | Subscription expiry (HTTP hung) | terminated;reason=timeout | high | ✅ | refer_reject `refer_http_timeout` |
| REFER-NOTIFY-7 | 6665 §4.2.2 | `expires` matches real timer | Advertised expires = the armed `refer_subscription_expiry_sec` | med | ✅ | `refer_subscription_state::the_first_notify_states_the_armed_subscription_duration` |
| REFER-NOTIFY-8 | 6665 §4.4.1 | NOTIFY 481/408 from referrer | Stop subscription, no NOTIFY into void | med | ❌ | add `notify_481_stops_subscription` |
| REFER-NOTIFY-9 | 3265 §3.2.4 | Late C 1xx after terminal NOTIFY | No NOTIFY after terminated | med | ✅ | refer_no_notify_after_terminated `no_notify_after_terminated` |
| REFER-NOTIFY-10 | 3515 §2.4.4; 6665 §4.2.1.2 | Every accepted REFER, own or relayed | A NOTIFY on the implicit subscription within 64·T1 of the 2xx; a relayed REFER charges the far party that stayed silent | high | ✅ | rfc-audit `refer-immediate-notify` |
| REFER-NOTIFY-11 | 6665 §4.2.2, §4.1.3 | NOTIFY after a terminated NOTIFY or an ending final | No further NOTIFY on that subscription; a relayed copy charges its writer | high | ✅ | rfc-audit `no-notify-after-terminated` |
| REFER-NOTIFY-12 | 6665 §4.1.3 | NOTIFY naming no subscription held (none opened, never formed, ended) | 481, or another 4xx/5xx; a relay that passed the far answer back is not charged | high | ✅ | rfc-audit `notify-without-subscription-481` |
| REFER-ID-2 | 3515 §2.4.6 | NOTIFY `id` across a transparent REFER relay | The relayed NOTIFY names the transferor's REFER by its own CSeq | high | ✅ | refer_transparent_relay `a_relayed_notify_names_the_refer_its_receiver_sent` |
| REFER-ID-3 | 3515 §2.4.6 | NOTIFY naming no `id` relayed after the transferor's first REFER was answered locally | The relayed NOTIFY names the transferor's REFER by `id`; where that REFER is its dialog's first, it leaves as it came | high | ✅ | refer_id_after_a_local_answer `*` |
| REFER-ID-4 | 3515 §2.4.6; 6086 §4.2 | Two nodes in series, REFER/NOTIFY and INFO each way, relayed by both or the REFER taken by the far node | Each NOTIFY reaching the referrer names its own REFER; INFO answered end to end | high | ✅ | two_b2buas_in_series `*` |

### Refer-To, Replaces (attended), Refer-Sub

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| REFER-TO-2 | 3515 §2.1 | Refer-To with embedded `?Replaces=` | Propagate Replaces to target INVITE | high | 🟡 | parsed (lazy_headers); currently dropped via 501 |
| REFER-TO-3 | 3515 §2.1 | Refer-To `;method=` non-INVITE | Honour/reject method param | low | ❌ | add `refer_to_method_param` |
| REPLACES-1 | 3891 §3 | Attended transfer (REFER+Replaces) | **Rejected 501** (non-goal: attended transfer) | high | ✅ (reject) | refer_reject `refer_replaces_rejected` |
| REPLACES-2 | 3891 §3 | INVITE-with-Replaces targeting existing dialog | Match Call-ID+tags, replace; no match → 481 | high | ⛔ | non-goal: attended transfer / Replaces |
| REPLACES-3 | 3891 §3 | Replaces early-only on confirmed dialog | 486 Busy Here | med | ⛔ | non-goal: attended transfer / Replaces |
| REPLACES-5 | 3891 §5 | Replaces unauthorized | 603 Declined | med | ⛔ | non-goal: attended transfer / Replaces |
| REFER-ID-1 | 3515 §2.4.6 | 2nd REFER while transfer active | 491 (serialize, by design) | med | ✅ | refer_gating second-refer, refer_reject `refer_second_during_authorizing` |
| REFER-SUB-1 | 4488 §3 | `Refer-Sub: false` | Honour (no NOTIFY) or echo in 202 | med | ❌ | add `refer_sub_false_no_notify` |
| REFERRED-BY-1 | 3892 | Referred-By present | Forward onto C INVITE | med | 🟡 | captured in code; add `referred_by_propagated_to_c` |

### Transfer concurrency, teardown, Reason, loops

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| REFER-TXN-1 | 3261 §14 | A re-INVITE during transfer phases | 491 in realigning, relay earlier | high | ✅ | refer_gating `a_reinvite_*` |
| REFER-TXN-4 | 5589 | A BYE during a-realign | Begin-termination BYEs B+C | high | ✅ | refer_full_transfer `refer_allow_full_a_bye_during_a_realign` |
| REFER-TXN-7 | 5589 §6.1 | Referrer BYE after the success NOTIFY (realign phases) | 200, B's leg ends alone, the transfer completes; the transferee's 2xx he left un-ACKed is ACKed by the stack | high | ✅ | refer_transferor_hangup, refer_referrer_leaves_unacked |
| REFER-TXN-8 | 5589 §6.1, 3261 §15.1.2 | Transfer completes, referrer still up | Merge releases B (BYE); B's crossing BYE answered 200; A↔C stay up | high | ✅ | refer_transferor_hangup |
| REFER-TXN-5 | 3515 | C answers but realign fails/timeout | Rollback BYE all 3 + CDR rollback | high | ✅ | refer_c_realign / refer_full_transfer reject+timeout |
| REFER-TXN-9 | 3261 §13.2.2.4, 3725 §4.1 | Transferee made no offer: the target offers in its 2xx to the offerless realign re-INVITE | The ACK waits for the transferee's answer and carries it (flow I); her refusal, her BYE or her watchdog (at most 60·T1 after the 2xx) answers the offer rejecting every stream before the BYE; the target's own BYE leaves it owed no ACK | high | ✅ | refer_delayed_offer_realign |
| REROUTE-1 | 3264 §8, 3261 §13.2.2.4, 3725 §4.1 | A release event reroutes an established call whose caller changed her session since her INVITE | The replacement INVITE makes no offer (a route's substitute excepted), its other body parts riding; the replacement offers in its 2xx, the ACK waits for the caller's answer and carries it, at most 60·T1; an answer given in a reliable provisional stands for a 2xx carrying none; a 2xx leaving no description fails the reroute, the caller never re-INVITEd (ADR-0074) | high | ✅ | release_reroute_current_session, release_reroute_delayed_offer, release_reroute_masked_18x, realign_reliable_answer |
| REFER-TXN-6 | 6665 §4.1 | Overall watchdog fires | Before the target answered: the transfer fails alone (408 sipfrag, target CANCELled), the call stands; the call ends where the transferee has no peer left. After: cancel all transfer timers, terminate | high | ✅ | refer_unanswered_target, refer_referrer_gone_target_silent, refer_target_silent_after_reroute, refer_timers `refer_overall_safety_fires` |
| REASON-1 | 3326 §2 | A/C BYE/CANCEL carries Reason | Propagate across legs, every line as it came; no Reason toward a media leg | med | ✅ | teardown_header_relay, early_dialog_bye, release_reason `a_relayed_cancel_states_each_of_the_cancellers_reason_lines_as_it_came`, `a_relayed_cause_never_reaches_a_media_leg` |
| REASON-3 | 3326 §2, 3261 §9.1, §13.2.2.4 | A 2xx crosses the stack's CANCEL, each fork's included | The BYE ending each such dialog states the `Reason` lines that CANCEL carried, and none of its other lines; where it carried none, it is a release of the stack's own: `own_release_reason` | med | ✅ | release_reason `the_bye_replacing_a_crossed_cancel_*`, `each_forks_bye_replacing_a_crossed_cancel_states_the_cancels_reason` |
| REASON-4 | 3326 §2 | A release no peer's BYE or CANCEL asked for (timer, duration cap, decision, DestroyLeg, a fork straggler's 2xx) | The deployment's one `own_release_reason` on each BYE where no other Reason is stated; never toward a media leg | med | ✅ | release_reason `an_own_release_*`, `a_peer_asked_release_*`, `a_fork_stragglers_bye_states_the_deployments_own_cause` |
| REASON-2 | 3326 §2 | B2BUA-initiated rollback/Replaces BYE | Include Reason header | med | ❌ | add `transfer_rollback_bye_reason` |
| LOOP-1 | 5589 §6.1 | Refer-To target == self/A-leg | Detect & reject self-transfer | med | ❌ | add `refer_to_self_loop_rejected` |
| LOOP-2 | 3261 §16.3 | Chained transfer | Bound via Max-Forwards | low | ❌ | add `refer_chain_max_forwards` |

---

## RFC 4028 / RTP / 3581 / 3263 / 3325 / 6442 / 4475 — Session timers, media, transport, identity, torture

### RFC 4028 Session Timers — **relayed end to end, or run per leg where the decision states a timer (ADR-0094)**

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| SESSTIMER-1 | §7.2/9 | One leg supports ST, other doesn't | With a timer stated: the leg without support is refreshed by the stack, the other negotiates its own | high | ✅ | `refresh::a_callee_without_timer_is_refreshed_by_us`, `refresh::a_caller_without_timer_is_refreshed_by_us`, `negotiation::the_unstated_side_takes_no_part` |
| SESSTIMER-2 | §5/8.1 | Session-Expires below Min-SE or 90 s | With `timer`: 422 + Min-SE, the callee not dialled, a refresh not relayed; without: relayed raised to the floor | high | ✅ | b2bua-harness `session_timer_floor::a_sub_floor_interval_with_timer_draws_422_with_the_floor`, `session_timer_floor::a_sub_floor_interval_without_timer_is_raised_to_the_floor`, `session_timer_floor::a_sub_floor_reinvite_with_timer_draws_422_and_never_reaches_the_peer`; rfc-audit `session-expires-at-least-min-se` |
| SESSTIMER-3 | §6 | B-leg returns 422 | Relayed: the 422 and its Min-SE reach A, which retries. With a timer stated: the INVITE sent once more on the same leg, asking that floor; a second 422 is the failure | high | ✅ | `session_timer_transparency::a_refused_interval_reaches_the_caller_with_the_callee_floor`, `second_invite::a_422_is_retried_once_on_the_same_leg` |
| SESSTIMER-4 | §7.4 | refresher=uac/uas assignment | With a timer stated: the role each party asks for, kept per leg across transactions | high | ✅ | `negotiation::each_party_takes_the_role_it_asks_for`, `negotiation::the_stack_takes_a_role_nobody_asks_for`, `refresh::a_refresher_that_flips_its_role` |
| SESSTIMER-5 | §10 | Missed refresh | With a timer stated: BYE to both legs at the interval less the smaller of 32 s and a third of it | high | ✅ | `expiry::no_refresh_ends_both_legs`, `connections::a_party_that_never_comes_back_ends_the_call_at_the_expiry`, `third_party::a_transfer_target_takes_the_timer_and_its_expiry_ends_the_call` |
| SESSTIMER-7 | §8.1 | Refresh-only re-INVITE/UPDATE | With a timer stated: an UPDATE without a body answered on its leg; a re-INVITE relayed, its 2xx refreshing both legs | high | ✅ | `refresh::the_callee_refreshes`, `expiry::a_relayed_reinvite_refreshes_both_legs` |
| SESSTIMER-10 | §10 | ST + OPTIONS keepalive both active | With a timer stated: no OPTIONS on its leg, unless its interval outlasts the idle window | high | ✅ | `probes::no_options_on_a_leg_with_a_timer`, `probes::an_interval_past_the_idle_window_is_probed` |
| SESSTIMER-11 | §9 | B2BUA is refresher | With a timer stated: UPDATE, or re-INVITE where the peer takes none, at half the interval; sent again until the expiry where it reaches nobody | high | ✅ | `refresh::we_refresh_a_callee_that_leaves_us_the_role`, `by_reinvite::no_update_in_allow_refreshes_by_reinvite`, `connections::a_refresh_lost_with_its_connection_is_sent_again` |
| SESSTIMER-12 | 3261 §8.1.3.1 | A relayed request finds its party disconnected | With a timer running there: its sender answered 500 + `Retry-After`, or 200 to a refresh whose offer changes nothing; the call kept until the away party's expiry | high | ✅ | `relayed_to_nobody::a_request_to_a_party_that_is_away_is_refused_for_now`, `refreshed_while_away::a_party_that_stays_away_is_the_one_whose_expiry_ends_the_call` |

> Note: the B2BUA relays `Session-Expires`, `Min-SE`, the `timer` tag of a
> session request's `Require`, and the re-INVITE / UPDATE refreshes, so two
> endpoints that both support the timer negotiate and refresh it end to end
> (`session_timer_transparency`). It holds the 90 s floor of §5 as a proxy
> does (§8.1): a session request supporting the timer below its floor draws
> 422 stating it, one that does not support it is relayed raised to the floor
> (`session_timer_floor`). Where one endpoint does not support it, nobody
> refreshes, unless the decision states a timer of the stack's own (ADR-0094,
> `own_session_timer`), and none of this is then relayed. A leg whose answers never
> reach the caller (a media leg, a leg dialled after the caller's INVITE
> completed) neither offers nor negotiates the timer. Liveness is the B2BUA's
> own OPTIONS keepalive (300 s).

### RTP / RTCP / mux / DTMF (B2BUA is signalling-only today; these are forward-looking for media-anchoring)

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| RTP-1 | 3551 §6 | Same codec both legs | Passthrough, no PT rewrite | high | ✅ | media_e2e transparent relay |
| RTP-3 | 3264 §5.1 | Port-0 declined stream | Propagate decline, no RTP alloc | high | 🟡 | media port-0 hold (negotiation); add relay-side assert |
| RTP-4 | 5761 | rtcp-mux asymmetry across legs | De-mux on non-mux leg | high | ❌ | add `rtcp_mux_asymmetric_legs` |
| RTP-6 | 4733 | telephone-event DTMF | Passthrough event PT (rewrite per leg) | high | ❌ | add `rtp_telephone_event_passthrough` |
| RTP-8 | 3550 §11 | Symmetric RTP behind NAT | Latch to observed source | high | 🟡 | media latching partial; add explicit `rtp_symmetric_latching_behind_nat` |
| RTP-10 | 5009/3960 | Early media bridging | One-way per direction (P-Early-Media) | med | ✅ | media `P-Early-Media` gate, promote_pem |

### rport / DNS / identity / torture

| ID | § | Scenario | Expected B2BUA behaviour | Sev | Status | Where / suggested test |
|----|---|----------|--------------------------|-----|--------|------------------------|
| RPORT-1 | 3581 §4 | rport on inbound Via | UAS responds to received:rport, stamps it | high | 🟡 | proxy `...keeps_the_received_rport_target`; rfc-audit `rport-echo` (the source port) and `response-destination` (§18.2.2, every UDP response) gate the SUT; add B2BUA UAS-path `rport_uas_response_to_source_port` |
| LOCATE-2 | 3263 §4.3 | First SRV target times out | Failover to next target | high | 🟡 | numbering_plan reroute on failure (app-list); no DNS SRV. add `locate_failover_next_srv_on_timeout` |
| LOCATE-3 | 3263/16.7 | B-leg 503 | Try next target, honour Retry-After | high | ✅ | fake_prack/suppress_18x `failover` on 503 |
| IDENT-1 | 3325 §5 | PAI from trusted peer | Forward only within trust domain | high | ❌ | add `pai_forward_within_trust_domain` |
| IDENT-2 | 3325 §7 | `Privacy: id` + PAI, untrusted egress | Strip PAI, anonymize | high | ❌ | add `pai_stripped_on_privacy_id_untrusted` |
| IDENT-4 | 6442 §4 | Geolocation transparency | Forward unless Routing:no; keep cid: body | med | 🟡 | parsed (lazy_headers); add transparency behaviour test |
| TORTURE-1 | 4475 §3.1.1 | Valid weird grammar | Parse, don't 400 | high | ✅ | parser, compliance_matrix rfc4475-valid |
| TORTURE-2 | 4475 §3.1.2 | Malformed message | 400/drop, never panic | high | ✅ | parser, compliance_matrix rfc4475-invalid |
| TORTURE-4 | 4475 | Oversized header/URI | Bounded, 400/513 | high | ✅ | the parser's header and URI length caps |
| TORTURE-8 | 4475 | Bad in-dialog message on live call | Reject without tearing down healthy call | high | ❌ | add `torture_indialog_bad_msg_no_call_leak` |

---

## Deliberate non-goals (documented, not scheduled)

These areas are RFC-relevant but **intentionally out of scope for now** (a
project decision). They are recorded here so the gap is explicit and
the decision is auditable — they are *not* bugs and not on the test backlog until
reconsidered.

| Area | RFC | Current behaviour | Decision |
|------|-----|-------------------|----------|
| **Attended transfer / Replaces** | 3515 + 3891 | REFER carrying `Replaces=` is rejected **501**; no dialog-replacement flow | Not supported on purpose. Blind transfer only. |
| **Auth challenge / relay** | 3261 §22 | No challenge of its own, no Digest challenge-response, no credentialed B-leg retry. A peer's `WWW-Authenticate` / `Proxy-Authenticate` is never relayed; its in-dialog 401/407 reaches the requester as 403 (AUTH-5) | Not supported on purpose for now. |
