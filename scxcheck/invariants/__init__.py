"""Definitions and checkable rules for the three project invariants."""

from __future__ import annotations

from dataclasses import replace

from .base import FormalStatement, Runtime


FORMAL = {
    "inv1": FormalStatement(
        "An iterator over a user DSQ returns each task at most once, skips newer entries, "
        "and returns tasks that still belong to the queue at the iterator step.",
        r"""\begin{aligned}
\forall I,p,\quad N_I(p) &\le 1,\\
\operatorname{return}(I,p,t) &\Rightarrow
\operatorname{dsq}(p,t)=q_I
\land \neg\operatorname{u32\_before}(s_I,s_p(t)).
\end{aligned}""",
        r"$q_I$ is the user queue allocation, $s_I$ its saved sequence, $s_p(t)$ the task’s enqueue stamp "
        r"at the iterator step, and $N_I(p)$ the number of returns of task $p$ by iterator $I$. "
        "The sequence comparison uses 32-bit wraparound ordering and assumes fewer than "
        "$2^{31}$ insertions over the iteration.",
        "The iterator is created in an RCU read-side section. After successful creation, membership "
        "and sequence are observed under the DSQ lock. The snapshot size bounds the number of returned tasks. "
        "If creation fails, the iterator’s next call returns NULL and destruction has no effect. "
        "The static checks cover lock classes at relevant accesses and shared iterator code patterns. "
        "The recorded iterator test exercises repeated moves back into the same queue.",
    ),
    "inv2": FormalStatement(
        "A successfully unlinked custom DSQ allocation stays invalid and empty until it is freed.",
        r"""\forall q\;\forall t\in[t_0(q),t_1(q)),\quad
\operatorname{id}(q,t)=\mathrm{SCX\_DSQ\_INVALID}
\land \operatorname{nr}(q,t)=0
\land \operatorname{tasks}(q,t)=\varnothing.""",
        r"$q$ is one allocation, $t_0$ is the invalidation write after unlink, $t_1$ is free, "
        r"and $\operatorname{tasks}(q,t)$ is the set of real tasks linked into $q$ at $t$. Reusing the numeric ID "
        "publishes a separate allocation.",
        "The property includes references another CPU retained across invalidation. "
        "Deferred re-enqueue checks task membership while the queue allocation exists. "
        "Recorded runtime tests exercise refusal of nonempty destruction and fresh lookup after removal.",
    ),
    "inv3": FormalStatement(
        "The team’s default CPU selection invariant states a lock precondition at selector entry, "
        "RCU protection for topology-mask reads, and an affinity postcondition for returned CPUs.",
        r"""\begin{aligned}
\operatorname{enterSelector}(p,t_e) &\Rightarrow
\operatorname{held}(\operatorname{piLock}(p),t_e)
\land\operatorname{irqDisabled}(t_e),\\
\operatorname{readTopology}(p,t) &\Rightarrow
\operatorname{rcuWithinPiLock}(p,t),\\
\operatorname{returnCPU}(K,p,c,t_r) &\Rightarrow
0\le c<\operatorname{nr\_cpu\_ids}
\land \operatorname{online}(c,t_r)
\land c\in\operatorname{cpus\_ptr}(p,t_r),\\
\operatorname{returnCPU}(K_{\rm and},p,c,t_r) &\Rightarrow c\in\operatorname{cpus\_allowed},\\
\operatorname{returnCPU}(K,p,c,t_r) \land \operatorname{nrAllowed}(p,t_r)=1
&\Rightarrow c=\operatorname{prev\_cpu}.
\end{aligned}""",
        r"$K$ is one of `scx_bpf_select_cpu_dfl`, `scx_bpf_select_cpu_and`, or "
        r"`__scx_bpf_select_cpu_and` on a call that enters `scx_select_cpu_dfl()` and returns a CPU. "
        r"$K_{\rm and}$ is `scx_bpf_select_cpu_and`, `cpus_allowed` is its supplied mask, "
        r"and `prev_cpu` is the previous CPU argument. $t_e$, $t$, and $t_r$ mark selector entry, "
        r"a dereference of an LLC or NUMA topology mask under nested RCU, and CPU return. "
        "The team definition excludes systems without built-in idle tracking.",
        "The checkers implement narrower conditions. The static checks accept either the PI lock "
        "or the runqueue lock class, check selected identity predicates for inherited locks before "
        "affinity reads and scx_select_cpu_dfl(), evaluate reached lockdep assertions, verify BTF "
        "entry flags (non-TRACING, KF_RCU, non-sleepable), check exit lock balance and absence of "
        "PI-lock double-acquisition, and verify AST binding to parameter `p` plus `ops_cpu_valid()`. "
        "The runtime test checks membership in `p->cpus_ptr` only for CPUs reported idle. The IRQ "
        "state, nesting, and wider CPU postconditions are outside those checks.",
    ),
}

RULE_TEXT = {
    "1.1": "Checks the DSQ lock class at enqueue stamp writes. On paths with dispatch_enqueue’s "
           "is_local flag set, checks the runqueue lock class instead.",
    "1.2": "Checks the DSQ lock class at the reads of cursor->priv and p->scx.dsq_seq, in the iterator "
           "step and in nldsq_cursor_lost_task().",
    "1.3": "Looks for a READ_ONCE snapshot read of dsq->seq and scans for later assignments to cursor->priv.",
    "1.4": "Checks that recognized call sources assigned to the iterator’s queue come from find_user_dsq().",
    "1.5": "Checks the comparison u32_before(cursor->priv, p->scx.dsq_seq): argument order, not negated or "
           "neutralised, as the loop condition of the iterator step and as a return-true condition "
           "of nldsq_cursor_lost_task().",
    "1.6": "Checks that the iterator step moves the cursor next to the returned task: list_move_tail() on a "
           "reverse walk, list_move() on a forward walk, with rev read from SCX_DSQ_ITER_REV.",
    "1.7": "Checks that dsq->seq is only written as dsq->seq + 1 and that p->scx.dsq_seq copies the "
           "incremented dsq->seq of the same queue.",
    "2.1": "Checks the DSQ lock class at writes of dsq->id. init_dsq() is exempt: it writes a fresh "
           "allocation before the queue is published in the hash (2.9).",
    "2.2": "Checks the DSQ lock class in dispatch_enqueue() at the dsq_inc_nr() call and at the accesses to "
           "the queue's list, rbtree and first_task. On paths with is_local set, checks the runqueue lock class.",
    "2.3": "Checks the DSQ lock class at every call of task_unlink_from_dsq(). In dispatch_dequeue(), on paths "
           "with is_local set, checks the runqueue lock class.",
    "2.4": "Runs the lockset analysis with two ordering marks in destroy_dsq(): a read of dsq->nr, and a use of "
           "&dsq->hash_node, each cleared when the DSQ lock is taken. Checks that both are set at the "
           "SCX_DSQ_INVALID write, in every context.",
    "2.5": "On the control-flow graph of destroy_dsq(), checks that the locked, tested and marked queue is one "
           "variable, that every path from taking its lock to the SCX_DSQ_INVALID write takes the nr == 0 edge "
           "and the edge where rhashtable_remove_fast() succeeded, and that no function called on the way "
           "releases the DSQ lock.",
    "2.6": "Checks that the only writers of dsq->id are init_dsq() and destroy_dsq(), and that every write "
           "in destroy_dsq() assigns SCX_DSQ_INVALID.",
    "2.7": "On the control-flow graph of dispatch_enqueue(), checks that the SCX_DSQ_INVALID test runs after "
           "the queue's lock, that the links and the count use the tested queue, that every path to a link "
           "passes the test unless is_local, and that the INVALID edge sets the queue to find_global_dsq() and "
           "locks it. Also checks that is_local is exactly dsq->id == SCX_DSQ_LOCAL and never reassigned, and "
           "that find_global_dsq() returns a built-in global DSQ.",
    "2.8": "Finds the calls of list and rbtree insertion primitives that put a task's node into a DSQ: only "
           "dispatch_enqueue() and move_local_task_to_local_dsq() (whose queue is a runqueue's local DSQ). "
           "Insertions into a list it cannot identify are INCOMPLETE. In each function, every link is followed "
           "by dsq_inc_nr() and every dsq_inc_nr() by a link. Checks that dsq->nr only changes by one in "
           "dsq_inc_nr()/dsq_dec_nr(), that every dsq_dec_nr() follows an unlink, and that a task is removed "
           "after dropped locks only past the nldsq_cursor_lost_task() re-check.",
    "2.9": "Checks that no code takes the address of dsq->id or dsq->nr, writes a DSQ's list or rbtree head "
           "directly, or memsets/memcpys a DSQ except init_dsq() (which zeroes it before setting it up), and that "
           "scx_bpf_create_dsq() publishes the queue in the hash only after init_dsq().",
    "2.10": "Checks that destroy_dsq() marks the queue inside rcu_read_lock() and puts it on the free list on "
            "every path, that the IRQ work only hands queues to call_rcu(), that the RCU callback (found from "
            "the call_rcu() argument) is never called directly, and that only it (or scx_bpf_create_dsq() before "
            "publication) frees a DSQ.",
    "2.11": "Checks the lockdep assertions on the DSQ lock reached from the kfunc against the computed locksets.",
    "3.1": "Checks for the PI lock or runqueue lock class at reads of p->cpus_ptr and p->nr_cpus_allowed.",
    "3.2": "At matching affinity reads and the scx_select_cpu_dfl() call in select_cpu_from_kfunc(), "
           "checks the task-argument validation flag in select_cpu and the runqueue equality flag in rq_locked.",
    "3.3": "Checks the required lock-class alternatives at reached lockdep assertions that name the PI lock.",
    "3.4": "Tests whether a CPU reported idle is in p->cpus_ptr.",
    "3.5": "Checks select_cpu kfunc registration metadata: excluded from BPF_PROG_TYPE_TRACING, "
           "marked KF_RCU, and not KF_SLEEPABLE.",
    "3.6": "Checks that select_cpu kfuncs preserve their entry lockset on all exits, have no unlock "
           "anomalies, and never double-acquire task_struct.pi_lock.",
    "3.7": "Checks the AST of select_cpu_from_kfunc() so all three locking cases bind to parameter p "
           "and ops_cpu_valid() validates prev_cpu before affinity reads.",
}


def all_invariants(session=None):
    from .inv1_iterator import INV1
    from .inv2_destroy import INV2
    from .inv3_select_cpu import INV3

    return [
        replace(
            inv,
            formal=FORMAL[inv.id],
            rules=[_report_rule(rule) for rule in inv.rules],
        )
        for inv in (INV1, INV2, INV3)
    ]


def _report_rule(rule):
    if isinstance(rule, Runtime) and rule.id == "3.4":
        return replace(rule, text=RULE_TEXT[rule.id], test="tests/runtime/p7_select_cpu_affinity")
    if rule.id in RULE_TEXT:
        return replace(rule, text=RULE_TEXT[rule.id])
    return rule
