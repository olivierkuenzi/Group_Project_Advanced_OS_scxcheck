"""Break individual mechanisms and verify the checker reports the right rule.

Why: a checker that says HOLDS for everything proves nothing. Each mutation
removes exactly one piece of the mechanism (a check, a lock, a lookup) and the
test asserts that (1) the verdict becomes VIOLATED and (2) the failing rule is
the one about that piece. The unmutated kernel is the control (test_checkers.py).

The end-to-end cases edit a temporary copy of build_policy.i, keeping
source line markers intact.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from scxcheck.invariants import all_invariants
from scxcheck.invariants.engine import Engine
from scxcheck.session import DEFAULT_PRE, Session

# id: (description, anchor line before the target or None, old text, new text,
#      invariant, kfunc, rule that must FAIL, context that must FAIL or None)
MUTATIONS: dict[str, tuple] = {
    "inv3-no-instance-check": (
        "select_cpu_from_kfunc no longer checks task_rq(p) == scx_locked_rq()",
        "} else if (scx_locked_rq()) {", "", "  if (0)",
        "inv3", "scx_bpf_select_cpu_dfl", "3.2", "rq_locked",
    ),
    "inv3-no-pi-lock": (
        "select_cpu_from_kfunc no longer takes p->pi_lock when nothing is held",
        None, "irq_flags = _raw_spin_lock_irqsave(&p->pi_lock);", "irq_flags = 0;",
        "inv3", "scx_bpf_select_cpu_dfl", "3.1", "unlocked",
    ),
    "inv3-leaked-pi-lock": (
        "select_cpu_from_kfunc forgets to unlock p->pi_lock on exit",
        None, "_raw_spin_unlock_irqrestore(&p->pi_lock, irq_flags);", "(void)irq_flags;",
        "inv3", "scx_bpf_select_cpu_dfl", "3.6", "unlocked",
    ),
    "inv3-double-pi-lock": (
        "select_cpu_from_kfunc skips in_select_cpu check and double-locks p->pi_lock",
        None, "if (__this_rq()->scx.in_select_cpu) {", "if (0) {",
        "inv3", "scx_bpf_select_cpu_dfl", "3.6", "select_cpu",
    ),
    "inv3-wrong-arg-task-ok": (
        "select_cpu_from_kfunc calls scx_kf_arg_task_ok on the wrong task (not parameter p)",
        "if (__this_rq()->scx.in_select_cpu) {", "", "  if (!scx_kf_arg_task_ok(sch, ((void *)0)))",
        "inv3", "scx_bpf_select_cpu_dfl", "3.7", None,
    ),
}


def mutate(text: str, anchor, old: str, new) -> str:
    lines = text.split("\n")
    if anchor is not None:
        # replace the whole line after the (unique) anchor line
        hits = [i for i, l in enumerate(lines) if l.strip() == anchor.strip()]
        assert len(hits) == 1, f"anchor {anchor!r} found {len(hits)} times"
        lines[hits[0] + 1] = new
    else:
        hits = [i for i, l in enumerate(lines) if old in l]
        assert len(hits) == 1, f"{old!r} found on {len(hits)} lines"
        i = hits[0]
        lines[i] = "" if new is None else lines[i].replace(old, new)
    return "\n".join(lines)


IN = "in"  # edit marker: (IN, function header line, old, new, nth occurrence after the header)


def mutate_in(text: str, header: str, old: str, new: str, nth: int = 1) -> str:
    lines = text.split("\n")
    start = [i for i, l in enumerate(lines) if l.startswith(header)]
    assert len(start) == 1, f"header {header!r} found {len(start)} times"
    hits = [i for i in range(start[0], len(lines)) if old in lines[i]]
    assert len(hits) >= nth, f"{old!r} found {len(hits)} times after {header!r}"
    lines[hits[nth - 1]] = lines[hits[nth - 1]].replace(old, new)
    return "\n".join(lines)


@pytest.fixture(scope="module")
def original():
    return (DEFAULT_PRE / "build_policy.i").read_text()


def mutated_session(tmp_path, edits, original=None):
    """Load the same AST input the mutation rewrites, preserving line markers."""
    text = (DEFAULT_PRE / "build_policy.i").read_text() if original is None else original
    for edit in edits:
        text = mutate_in(text, *edit[1:]) if edit[0] == IN else mutate(text, *edit)
    pre = tmp_path / "pre"
    pre.mkdir()
    for f in os.listdir(DEFAULT_PRE):
        if f != "build_policy.i":
            os.symlink(DEFAULT_PRE / f, pre / f)
    (pre / "build_policy.i").write_text(text)
    return Session(pre=pre)


# Invariant 1: each mutation breaks one piece of the snapshot mechanism
MUTATIONS.update({
    "inv1-iter-next-unlocked": (
        "bpf_iter_scx_dsq_next steps the cursor without dsq->lock",
        None, "= class_raw_spinlock_irqsave_constructor(&kit->dsq->lock)", None,
        "inv1", "bpf_iter_scx_dsq_next", "1.2", None,
    ),
    "inv1-iter-any-dsq": (
        "bpf_iter_scx_dsq_new accepts built-in DSQs",
        None, "kit->dsq = find_user_dsq(sch, dsq_id);", "kit->dsq = find_global_dsq(sch, 0);",
        "inv1", "bpf_iter_scx_dsq_new", "1.4", None,
    ),
    "inv1-stamp-no-increment": (
        "dispatch_enqueue no longer increments dsq->seq (seq + 0)",
        None, "= (dsq->seq + 1); } while (0);", "= (dsq->seq + 0); } while (0);",
        "inv1", "scx_bpf_dsq_move", "1.7", None,
    ),
    "inv1-stamp-constant": (
        "dispatch_enqueue stamps every task with 0 instead of dsq->seq",
        None, " p->scx.dsq_seq = dsq->seq;", " p->scx.dsq_seq = 0;",
        "inv1", "scx_bpf_dsq_move", "1.7", None,
    ),
    "inv1-step-args-swapped": (
        "nldsq_cursor_next_task compares u32_before(p->scx.dsq_seq, cursor->priv)",
        None, "u32_before(cursor->priv, p->scx.dsq_seq)), 0));", "u32_before(p->scx.dsq_seq, cursor->priv)), 0));",
        "inv1", "bpf_iter_scx_dsq_next", "1.5", None,
    ),
    "inv1-lost-args-swapped": (
        "nldsq_cursor_lost_task compares u32_before(p->scx.dsq_seq, cursor->priv)",
        None, "|| u32_before(cursor->priv, p->scx.dsq_seq) ||", "|| u32_before(p->scx.dsq_seq, cursor->priv) ||",
        "inv1", "scx_bpf_dsq_move", "1.5", None,
    ),
    "inv1-step-filter-negated": (
        "nldsq_cursor_next_task loops while !u32_before(...): it skips the old tasks and returns the new ones",
        None, "__builtin_expect(!!(u32_before(cursor->priv, p->scx.dsq_seq)), 0));",
        "__builtin_expect(!!(!u32_before(cursor->priv, p->scx.dsq_seq)), 0));",
        "inv1", "bpf_iter_scx_dsq_next", "1.5", None,
    ),
    "inv1-lost-filter-disabled": (
        "nldsq_cursor_lost_task's comparison is neutralised with && 0",
        None, "|| u32_before(cursor->priv, p->scx.dsq_seq) ||", "|| (u32_before(cursor->priv, p->scx.dsq_seq) && 0) ||",
        "inv1", "scx_bpf_dsq_move", "1.5", None,
    ),
    "inv1-no-forward-move": (
        "nldsq_cursor_next_task no longer moves the cursor on a forward walk",
        None, "list_move(&cursor->node, &p->scx.dsq_list.node);", ";",
        "inv1", "bpf_iter_scx_dsq_next", "1.6", None,
    ),
    "inv1-reverse-moves-task": (
        "nldsq_cursor_next_task moves the task instead of the cursor on a reverse walk",
        None, "list_move_tail(&cursor->node, &p->scx.dsq_list.node);", "list_move_tail(&p->scx.dsq_list.node, &cursor->node);",
        "inv1", "bpf_iter_scx_dsq_next", "1.6", None,
    ),
})


# Invariant 2: each mutation breaks one piece of the destroy / enqueue / count / free mechanism
DESTROY_REFUSAL = '  scx_exit((sch), SCX_EXIT_ERROR, 0, "attempting to destroy in-use dsq 0x%016llx (nr=%u)", dsq->id, dsq->nr);'
MUTATIONS.update({
    "inv2-no-count-guard": (
        "destroy_dsq no longer refuses a queue that still has tasks",
        None, " if (dsq->nr) {", " if (0) {",
        "inv2", "scx_bpf_destroy_dsq", "2.4", None,
    ),
    "inv2-count-guard-dead-goto": (
        "destroy_dsq tests dsq->nr but the refusal's goto is dead code (if (0))",
        DESTROY_REFUSAL, "", "  if (0)",
        "inv2", "scx_bpf_destroy_dsq", "2.5", None,
    ),
    "inv2-unlock-before-invalid": (
        "destroy_dsq drops dsq->lock before writing SCX_DSQ_INVALID",
        None, " dsq->id = SCX_DSQ_INVALID;", " _raw_spin_unlock_irqrestore(&dsq->lock, flags); dsq->id = SCX_DSQ_INVALID;",
        "inv2", "scx_bpf_destroy_dsq", "2.1", None,
    ),
    "inv2-relock-before-invalid": (
        "destroy_dsq drops and retakes dsq->lock between the count test and the INVALID write",
        None, " dsq->id = SCX_DSQ_INVALID;",
        " _raw_spin_unlock_irqrestore(&dsq->lock, flags); flags = _raw_spin_lock_irqsave(&dsq->lock); "
        "dsq->id = SCX_DSQ_INVALID;",
        "inv2", "scx_bpf_destroy_dsq", "2.4", None,
    ),
    "inv2-stray-id-writer": (
        "reenq_user resets dsq->id: the ID no longer stays INVALID",
        None, "  dispatch_dequeue_locked(p, dsq);", "  dispatch_dequeue_locked(p, dsq); dsq->id = 0;",
        "inv2", "scx_bpf_dsq_reenq", "2.6", None,
    ),
    "inv2-destroy-rewrites-id": (
        "destroy_dsq writes INVALID, then a valid ID through an alias",
        None, " dsq->id = SCX_DSQ_INVALID;", " dsq->id = SCX_DSQ_INVALID; { struct scx_dispatch_q *d = dsq; d->id = 0; }",
        "inv2", "scx_bpf_destroy_dsq", "2.6", None,
    ),
    "inv2-no-invalid-check": (
        "dispatch_enqueue no longer checks for a destroyed queue",
        None, "if (__builtin_expect(!!(dsq->id == SCX_DSQ_INVALID), 0)) {", "if (__builtin_expect(!!(0), 0)) {",
        "inv2", "scx_bpf_dsq_insert", "2.7", None,
    ),
    "inv2-inverted-invalid-check": (
        "dispatch_enqueue redirects live queues and links into destroyed ones (== becomes !=)",
        None, "if (__builtin_expect(!!(dsq->id == SCX_DSQ_INVALID), 0)) {",
        "if (__builtin_expect(!!(dsq->id != SCX_DSQ_INVALID), 0)) {",
        "inv2", "scx_bpf_dsq_insert", "2.7", None,
    ),
    "inv2-no-fallback": (
        "dispatch_enqueue keeps a destroyed queue instead of switching to the global DSQ",
        None, "   dsq = find_global_dsq(sch, task_cpu(p));", "   (void)dsq;",
        "inv2", "scx_bpf_dsq_insert", "2.7", None,
    ),
    "inv2-invalid-counts-as-local": (
        "is_local also holds for an INVALID queue, which then skips the lock and the test",
        None, " bool is_local = dsq->id == SCX_DSQ_LOCAL;",
        " bool is_local = dsq->id == SCX_DSQ_LOCAL || dsq->id == SCX_DSQ_INVALID;",
        "inv2", "scx_bpf_dsq_insert", "2.7", None,
    ),
    "inv2-uncounted-enqueue": (
        "dispatch_enqueue links the task without dsq_inc_nr(): nr == 0 with a linked task",
        None, " dsq_inc_nr(dsq, p, enq_flags);", " (void)enq_flags;",
        "inv2", "scx_bpf_dsq_insert", "2.8", None,
    ),
    "inv2-stray-link": (
        "reenq_user links a task into the DSQ outside dispatch_enqueue, uncounted",
        None, "  dispatch_dequeue_locked(p, dsq);",
        "  dispatch_dequeue_locked(p, dsq); list_add_tail(&p->scx.dsq_list.node, &dsq->list);",
        "inv2", "scx_bpf_dsq_reenq", "2.8", None,
    ),
    "inv2-stray-count-writer": (
        "reenq_user writes dsq->nr outside dsq_inc_nr / dsq_dec_nr",
        None, "  dispatch_dequeue_locked(p, dsq);", "  dispatch_dequeue_locked(p, dsq); dsq->nr = 0;",
        "inv2", "scx_bpf_dsq_reenq", "2.8", None,
    ),
    "inv2-no-lost-recheck": (
        "reenq_user removes a task it may have lost while switching locks",
        "if (nldsq_cursor_lost_task(&cursor, task_rq, dsq, p))", None, "    (void)0;",
        "inv2", "scx_bpf_dsq_reenq", "2.8", None,
    ),
    "inv2-id-written-through-pointer": (
        "reenq_user resets dsq->id through a pointer to the field",
        None, "  dispatch_dequeue_locked(p, dsq);", "  dispatch_dequeue_locked(p, dsq); { u64 *idp = &dsq->id; *idp = 0; }",
        "inv2", "scx_bpf_dsq_reenq", "2.9", None,
    ),
    "inv2-stray-memset": (
        "reenq_user overwrites the whole DSQ with memset",
        None, "  dispatch_dequeue_locked(p, dsq);", "  dispatch_dequeue_locked(p, dsq); memset(dsq, 0, sizeof(*dsq));",
        "inv2", "scx_bpf_dsq_reenq", "2.9", None,
    ),
    "inv2-no-zero-init": (
        "init_dsq no longer zeroes the new queue, so nr does not start at 0",
        None, "memset(dsq, 0, sizeof(*dsq));", "(void)dsq;",
        "inv2", "scx_bpf_create_dsq", "2.9", None,
    ),
    "inv2-free-without-rcu": (
        "the free IRQ work frees the queue directly instead of after an RCU grace period",
        None, "call_rcu(&dsq->rcu, free_dsq_rcufn);", "free_dsq_rcufn(&dsq->rcu);",
        "inv2", "scx_bpf_destroy_dsq", "2.10", None,
    ),
    "inv2-kfree-before-grace-period": (
        "the free IRQ work kfree()s the queue before handing it to call_rcu",
        None, "  call_rcu(&dsq->rcu, free_dsq_rcufn);", "  { kfree(dsq); call_rcu(&dsq->rcu, free_dsq_rcufn); }",
        "inv2", "scx_bpf_destroy_dsq", "2.10", None,
    ),
})



# Invariant 2, mutations that need several edits or one inside a named function.
DESTROY_HDR = "static void destroy_dsq(struct scx_sched *sch, u64 dsq_id)"
DEQUEUE_HDR = "static void dispatch_dequeue(struct rq *rq, struct task_struct *p)"
REENQ_USER_HDR = "static void reenq_user(struct rq *rq, struct scx_dispatch_q *dsq, u64 reenq_flags)"
CREATE_HDR = ("__attribute__((__used__)) __attribute__((__noinline__)) s32 scx_bpf_create_dsq(u64 dsq_id, s32 node, "
              "const struct bpf_prog_aux *aux)")
ENQUEUE_LOCK = "  _raw_spin_lock_nested(&dsq->lock, (enq_flags & SCX_ENQ_NESTED) ? 1 : 0);"
INVALID_TEST = "if (__builtin_expect(!!(dsq->id == SCX_DSQ_INVALID), 0)) {"
REDIRECT = "   dsq = find_global_dsq(sch, task_cpu(p));"
REENQ_HOOK = "  dispatch_dequeue_locked(p, dsq);"
FREE_RCU = "  call_rcu(&dsq->rcu, free_dsq_rcufn);"
FREE_WORK_HDR = "static void free_dsq_irq_workfn(struct irq_work *irq_work)"
HASH_REMOVE = "if (rhashtable_remove_fast(&sch->dsq_hash, &dsq->hash_node,"
NR_TEST = " if (dsq->nr) {"
OTHER_DSQ = "find_global_dsq(sch, 0)"


def _after(line, extra):
    return (None, line, line + extra)


# id: (description, edits, kfunc, rule that must FAIL)
INV2_EDITS: dict[str, tuple] = {
    "nr-test-reversed": ("destroy_dsq refuses only when 0 > dsq->nr, never true for an unsigned count",
                         [(None, NR_TEST, " if (0 > dsq->nr) {")], "scx_bpf_destroy_dsq", "2.5"),
    "nr-test-narrowed": ("destroy_dsq tests (u8)dsq->nr: a queue with 256 tasks passes",
                         [(None, NR_TEST, " if ((u8)dsq->nr) {")], "scx_bpf_destroy_dsq", "2.5"),
    "nr-test-other-queue": ("destroy_dsq tests the count of another queue",
                            [(None, NR_TEST, f" if ({OTHER_DSQ}->nr) {{")], "scx_bpf_destroy_dsq", "2.5"),
    "hash-removal-ignored": ("destroy_dsq ignores the result of rhashtable_remove_fast()",
                             [(None, HASH_REMOVE, "if (0 & rhashtable_remove_fast(&sch->dsq_hash, &dsq->hash_node,")],
                             "scx_bpf_destroy_dsq", "2.5"),
    "events-in-one-statement": (
        "destroy_dsq locks, reads nr, removes and marks in one comma expression, skipping the nr test",
        [(None, " dsq->id = SCX_DSQ_INVALID;", " ;"),
         (None, "flags = _raw_spin_lock_irqsave(&dsq->lock); } while (0);",
          "flags = _raw_spin_lock_irqsave(&dsq->lock), (void)dsq->nr, (void)rhashtable_remove_fast(&sch->dsq_hash, "
          "&dsq->hash_node, dsq_hash_params), dsq->id = SCX_DSQ_INVALID; } while (0);"),
         (None, HASH_REMOVE, "if ((0,"),
         (IN, DESTROY_HDR, "dsq_hash_params))", "0))", 1),
         (IN, DESTROY_HDR, "  goto out_unlock_dsq;", "  ;", 2),
         (None, '"attempting to destroy in-use dsq 0x%016llx (nr=%u)", dsq->id, dsq->nr);',
          '"attempting to destroy in-use dsq 0x%016llx (nr=%u)", dsq->id, dsq->nr); '
          'llist_add(&dsq->free_node, &dsqs_to_free);')],
        "scx_bpf_destroy_dsq", "2.5"),
    "unlink-without-lock": ("dispatch_dequeue unlinks the task without dsq->lock",
                            [(IN, DEQUEUE_HDR, "  _raw_spin_lock(&dsq->lock);", "  ;", 1),
                             (IN, DEQUEUE_HDR, "  _raw_spin_unlock(&dsq->lock);", "  ;", 1)],
                            "scx_bpf_dsq_move", "2.3"),
    "count-outside-lock": ("dispatch_enqueue drops dsq->lock around dsq_inc_nr()",
                           [(None, " dsq_inc_nr(dsq, p, enq_flags);",
                             " if (!is_local) _raw_spin_unlock(&dsq->lock); dsq_inc_nr(dsq, p, enq_flags); "
                             "if (!is_local) _raw_spin_lock(&dsq->lock);")],
                           "scx_bpf_dsq_insert", "2.2"),
    "invalid-test-other-queue": ("dispatch_enqueue tests another queue for INVALID",
                                 [(None, INVALID_TEST,
                                   f"if (__builtin_expect(!!({OTHER_DSQ}->id == SCX_DSQ_INVALID), 0)) {{")],
                                 "scx_bpf_dsq_insert", "2.7"),
    "invalid-test-narrowed": ("dispatch_enqueue tests (u32)dsq->id, which never equals SCX_DSQ_INVALID",
                              [(None, INVALID_TEST,
                                "if (__builtin_expect(!!((u32)dsq->id == SCX_DSQ_INVALID), 0)) {")],
                              "scx_bpf_dsq_insert", "2.7"),
    "enqueue-locks-other-queue": ("dispatch_enqueue locks another queue",
                                  [(None, ENQUEUE_LOCK, ENQUEUE_LOCK.replace("&dsq->lock", f"&{OTHER_DSQ}->lock"))],
                                  "scx_bpf_dsq_insert", "2.7"),
    "count-other-queue": ("dispatch_enqueue counts the task on another queue",
                          [(None, " dsq_inc_nr(dsq, p, enq_flags);", f" dsq_inc_nr({OTHER_DSQ}, p, enq_flags);")],
                          "scx_bpf_dsq_insert", "2.7"),
    "redirect-discarded": ("dispatch_enqueue calls find_global_dsq() but keeps the destroyed queue",
                           [(None, REDIRECT, "   (void)find_global_dsq(sch, task_cpu(p));")],
                           "scx_bpf_dsq_insert", "2.7"),
    "redirect-not-locked": ("dispatch_enqueue switches to the global DSQ without locking it",
                            [(None, REDIRECT, REDIRECT + " if (0)")], "scx_bpf_dsq_insert", "2.7"),
    "is-local-reassigned": ("is_local is widened to INVALID queues after its declaration",
                            [_after(" bool is_local = dsq->id == SCX_DSQ_LOCAL;",
                                    " is_local = is_local || dsq->id == SCX_DSQ_INVALID;")],
                            "scx_bpf_dsq_insert", "2.7"),
    "global-returns-custom": ("find_global_dsq() can return a custom queue",
                              [(None, " return &sch->pnode[cpu_to_node(cpu)]->global_dsq;",
                                " if (cpu < 0) { struct scx_dispatch_q *d = *(struct scx_dispatch_q **)sch; return &d[0]; }"
                                " return &sch->pnode[cpu_to_node(cpu)]->global_dsq;")],
                              "scx_bpf_dsq_insert", "2.7"),
    "link-before-test": ("dispatch_enqueue links the task with list_move_tail() before the INVALID test",
                         [_after(ENQUEUE_LOCK, " list_move_tail(&p->scx.dsq_list.node, &dsq->list);")],
                         "scx_bpf_dsq_insert", "2.7"),
    "rb-find-add-link": ("reenq_user links the task with rb_find_add(), uncounted",
                         [_after(REENQ_HOOK, " rb_find_add(&p->scx.dsq_priq, &dsq->priq, (void *)0);")],
                         "scx_bpf_dsq_reenq", "2.8"),
    "bulk-move-link": ("reenq_user links the task with list_bulk_move_tail(), uncounted",
                       [_after(REENQ_HOOK,
                               " list_bulk_move_tail(&dsq->list, &p->scx.dsq_list.node, &p->scx.dsq_list.node);")],
                       "scx_bpf_dsq_reenq", "2.8"),
    "splice-from-local-list": ("reenq_user puts the task on a local list and splices it into the DSQ",
                               [_after(REENQ_HOOK, " { struct list_head t; INIT_LIST_HEAD(&t); "
                                       "list_add_tail(&p->scx.dsq_list.node, &t); list_splice(&t, &dsq->list); }")],
                               "scx_bpf_dsq_reenq", "2.8"),
    "count-without-link": ("reenq_user calls dsq_inc_nr() without linking a task",
                           [(IN, REENQ_USER_HDR, " struct rq *locked_rq = rq;",
                             " struct rq *locked_rq = rq; dsq_inc_nr(dsq, (struct task_struct *)rq, 0);", 1)],
                           "scx_bpf_dsq_reenq", "2.8"),
    "local-move-to-custom": ("move_local_task_to_local_dsq is given a custom queue",
                             [(None, " struct scx_dispatch_q *dst_dsq = &dst_rq->scx.local_dsq;",
                               " struct scx_dispatch_q *dst_dsq = find_user_dsq(sch, enq_flags);")],
                             "scx_bpf_dsq_move", "2.8"),
    "decrement-before-unlink": ("task_unlink_from_dsq decrements before unlinking",
                                [(None, " dsq_dec_nr(dsq, p);", " ;"),
                                 (IN, "static void task_unlink_from_dsq(struct task_struct *p,",
                                  " list_del_init(&p->scx.dsq_list.node);",
                                  " dsq_dec_nr(dsq, p); list_del_init(&p->scx.dsq_list.node);", 1)],
                                "scx_bpf_dsq_reenq", "2.8"),
    "raw-head-write": ("reenq_user writes the DSQ list head directly",
                       [_after(REENQ_HOOK, " dsq->list.next = &p->scx.dsq_list.node;")], "scx_bpf_dsq_reenq", "2.9"),
    "builtin-memset": ("reenq_user clears the whole DSQ with __builtin_memset",
                       [_after(REENQ_HOOK, " __builtin_memset(dsq, 0, sizeof(*dsq));")], "scx_bpf_dsq_reenq", "2.9"),
    "publish-before-init": ("scx_bpf_create_dsq publishes the queue and initializes it in the same statement",
                            [(IN, CREATE_HDR, " ret = init_dsq(dsq, dsq_id, ((void *)0));", " ret = 0;", 1),
                             (IN, CREATE_HDR, "dsq_hash_params);",
                              "dsq_hash_params), init_dsq(dsq, dsq_id, ((void *)0));", 1)],
                            "scx_bpf_create_dsq", "2.9"),
    "mark-outside-rcu": ("destroy_dsq no longer takes rcu_read_lock()",
                         [(IN, DESTROY_HDR, " rcu_read_lock();", " ;", 1)], "scx_bpf_destroy_dsq", "2.10"),
    "skip-free-list": ("destroy_dsq never puts the queue on the free list",
                       [(None, " if (llist_add(&dsq->free_node, &dsqs_to_free))", " if (0)")],
                       "scx_bpf_destroy_dsq", "2.10"),
    "rcu-callback-called-directly": ("destroy_dsq also calls the RCU callback directly",
                                     [_after("  irq_work_queue(&free_dsq_irq_work);", " free_dsq_rcufn(&dsq->rcu);")],
                                     "scx_bpf_destroy_dsq", "2.10"),
    "kfree-sensitive": ("destroy_dsq frees the queue with kfree_sensitive() before the grace period",
                        [_after("  irq_work_queue(&free_dsq_irq_work);", " kfree_sensitive(dsq);")],
                        "scx_bpf_destroy_dsq", "2.10"),
    "rcu-callback-frees-early": (
        "call_rcu gets a callback whose name contains free_dsq_rcufn but that is not it",
        [(None, FREE_WORK_HDR,
          "static void free_dsq_rcufn_now(struct callback_head *rcu) { kfree(rcu); } " + FREE_WORK_HDR),
         (None, FREE_RCU, "  call_rcu(&dsq->rcu, free_dsq_rcufn_now);")],
        "scx_bpf_destroy_dsq", "2.10"),
}


@pytest.mark.parametrize("mid", sorted(INV2_EDITS))
def test_inv2_mutation_is_caught(mid, original, tmp_path):
    desc, edits, kfunc, rule = INV2_EDITS[mid]
    s = mutated_session(tmp_path, edits, original)
    v = Engine(s).check({i.id: i for i in all_invariants(s)}["inv2"], kfunc)
    fails = sorted({c.rule for c in v.checks if c.status == "FAIL"})
    assert v.verdict.startswith("VIOLATED"), f"{desc}: verdict {v.verdict}"
    assert rule in fails, f"{desc}: failing rules {fails}"


def test_inv2_unidentified_list_is_not_a_proof(original, tmp_path):
    """A task node inserted through a local pointer to the DSQ's list head: the checker cannot tell
    which list it is, so it must not say HOLDS."""
    s = mutated_session(tmp_path, [_after(REENQ_HOOK, " { struct list_head *h = &dsq->list; "
                                          "list_add_tail(&p->scx.dsq_list.node, h); }")], original)
    v = Engine(s).check({i.id: i for i in all_invariants(s)}["inv2"], "scx_bpf_dsq_reenq")
    assert v.static_status == "INCOMPLETE"
    assert any(c.rule == "2.8" and c.status == "INCOMPLETE" for c in v.checks)


@pytest.mark.parametrize("mid", sorted(MUTATIONS))
def test_mutation_is_caught(mid, original, tmp_path):
    desc, anchor, old, new, inv_id, kfunc, rule, ctx = MUTATIONS[mid]
    s = mutated_session(tmp_path, [(anchor, old, new)], original)
    inv = {i.id: i for i in all_invariants(s)}[inv_id]
    v = Engine(s).check(inv, kfunc)
    fails = [c for c in v.checks if c.status == "FAIL"]
    assert v.verdict.startswith("VIOLATED"), f"{desc}: verdict {v.verdict}"
    assert any(c.rule == rule for c in fails), f"{desc}: failing rules {sorted({c.rule for c in fails})}"
    if ctx is not None:
        assert any(c.rule == rule and c.ctx == ctx for c in fails)


def test_mutations_preserve_lines(original):
    n = original.count("\n")
    for mid, (_, anchor, old, new, *_rest) in MUTATIONS.items():
        assert mutate(original, anchor, old, new).count("\n") == n, mid


def test_inv2_helper_that_relocks_breaks_the_hold(original, tmp_path):
    """destroy_dsq calls a helper that drops and retakes dsq->lock before writing SCX_DSQ_INVALID:
    the lock is held at the write (2.1 passes), the marks of 2.4 are not reset (the relock is in
    the callee), but it is not one hold (2.5)."""
    s = mutated_session(tmp_path, [
        (None, "static void destroy_dsq(struct scx_sched *sch, u64 dsq_id)",
         "static void mut_relock(struct scx_dispatch_q *d, unsigned long f) { _raw_spin_unlock_irqrestore(&d->lock, f); "
         "f = _raw_spin_lock_irqsave(&d->lock); } static void destroy_dsq(struct scx_sched *sch, u64 dsq_id)"),
        (None, " dsq->id = SCX_DSQ_INVALID;", " mut_relock(dsq, flags); dsq->id = SCX_DSQ_INVALID;"),
    ], original)
    inv2 = {i.id: i for i in all_invariants(s)}["inv2"]
    v = Engine(s).check(inv2, "scx_bpf_destroy_dsq")
    assert v.static_status == "VIOLATED"
    assert any(c.rule == "2.5" and c.status == "FAIL" for c in v.checks)
    assert not any(c.rule == "2.1" and c.status == "FAIL" for c in v.checks)


def test_inv2_check_before_lock_is_not_a_proof(original, tmp_path):
    """The INVALID test moved before dsq->lock: the checker cannot recognise the test any more and
    must not say HOLDS."""
    lock = "  _raw_spin_lock_nested(&dsq->lock, (enq_flags & SCX_ENQ_NESTED) ? 1 : 0);"
    test = "if (__builtin_expect(!!(dsq->id == SCX_DSQ_INVALID), 0)) {"
    s = mutated_session(tmp_path, [
        (None, lock, "  ;"),
        (None, test, "if (__builtin_expect(!!(dsq->id == SCX_DSQ_INVALID), 0) || (_raw_spin_lock(&dsq->lock), 0)) {"
                     " _raw_spin_lock(&dsq->lock);"),
    ], original)
    inv2 = {i.id: i for i in all_invariants(s)}["inv2"]
    v = Engine(s).check(inv2, "scx_bpf_dsq_insert")
    assert v.static_status in {"VIOLATED", "INCOMPLETE"}
    assert any(c.rule == "2.7" and c.status in {"FAIL", "INCOMPLETE"} for c in v.checks)


def test_j31_upstream_fix_resolves_violation(original, tmp_path):
    """Applying Wanwu Li's upstream fix (scx_task_sched(p) -> sch) turns J31 from VIOLATED to HOLDS."""
    old = 'scx_exit((scx_task_sched(p)), SCX_EXIT_ERROR, 0, "__scx_bpf_select_cpu_and() must be used");'
    new = 'scx_exit((sch), SCX_EXIT_ERROR, 0, "__scx_bpf_select_cpu_and() must be used");'
    assert mutate(original, None, old, new).count("\n") == original.count("\n")
    s = mutated_session(tmp_path, [(None, old, new)], original)
    inv3 = {i.id: i for i in all_invariants(s)}["inv3"]
    v = Engine(s).check(inv3, "scx_bpf_select_cpu_and")
    assert v.verdict == "HOLDS + RUNTIME"
    assert not [c for c in v.checks if c.status == "FAIL"]
