# scxcheck — Invariant report

Linux 7.1.0-p7-lockdep (`8cd9520d35a6`) · arm64 · lockdep enabled · PROVE_RCU enabled · EXT_SUB_SCHED enabled · 59 kfuncs

Preprocessed with Ubuntu clang version 21.1.8 (6ubuntu1).

The selected source and configuration metadata are compatible with the recorded VM build used on December 10, 2026.

Analysis state cap `4,096` per CFG node. Report generation requires the analysis to finish without state discarded by the cap.

[Results](#1-results) · [Findings](#2-findings) · [Rules](#3-rules) · [Evidence by kfunc](#4-evidence-by-kfunc)

## Formal invariants

**Inv1 — DSQ iterator snapshot.** An iterator over a user DSQ returns each task at most once, skips newer entries, and returns tasks that still belong to the queue at the iterator step.

$$
\begin{aligned}
\forall I,p,\quad N_I(p) &\le 1,\\
\operatorname{return}(I,p,t) &\Rightarrow
\operatorname{dsq}(p,t)=q_I
\land \neg\operatorname{u32\_before}(s_I,s_p(t)).
\end{aligned}
$$

$q_I$ is the user queue allocation, $s_I$ its saved sequence, $s_p(t)$ the task’s enqueue stamp at the iterator step, and $N_I(p)$ the number of returns of task $p$ by iterator $I$. The sequence comparison uses 32-bit wraparound ordering and assumes fewer than $2^{31}$ insertions over the iteration.

The iterator is created in an RCU read-side section. After successful creation, membership and sequence are observed under the DSQ lock. The snapshot size bounds the number of returned tasks. If creation fails, the iterator’s next call returns NULL and destruction has no effect. The static checks cover lock classes at relevant accesses and shared iterator code patterns. The recorded iterator test exercises repeated moves back into the same queue.

**Inv2 — Destroyed custom DSQs stay empty.** A successfully unlinked custom DSQ allocation stays invalid and empty until it is freed.

$$
\forall q\;\forall t\in[t_0(q),t_1(q)),\quad
\operatorname{id}(q,t)=\mathrm{SCX\_DSQ\_INVALID}
\land \operatorname{nr}(q,t)=0
\land \operatorname{tasks}(q,t)=\varnothing.
$$

$q$ is one allocation, $t_0$ is the invalidation write after unlink, $t_1$ is free, and $\operatorname{tasks}(q,t)$ is the set of real tasks linked into $q$ at $t$. Reusing the numeric ID publishes a separate allocation.

The property includes references another CPU retained across invalidation. Deferred re-enqueue checks task membership while the queue allocation exists. Recorded runtime tests exercise refusal of nonempty destruction and fresh lookup after removal.

**Inv3 — pi_lock and affinity in default CPU selection.** The team’s default CPU selection invariant states a lock precondition at selector entry, RCU protection for topology-mask reads, and an affinity postcondition for returned CPUs.

$$
\begin{aligned}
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
\end{aligned}
$$

$K$ is one of `scx_bpf_select_cpu_dfl`, `scx_bpf_select_cpu_and`, or `__scx_bpf_select_cpu_and` on a call that enters `scx_select_cpu_dfl()` and returns a CPU. $K_{\rm and}$ is `scx_bpf_select_cpu_and`, `cpus_allowed` is its supplied mask, and `prev_cpu` is the previous CPU argument. $t_e$, $t$, and $t_r$ mark selector entry, a dereference of an LLC or NUMA topology mask under nested RCU, and CPU return. The team definition excludes systems without built-in idle tracking.

The checkers implement narrower conditions. The static checks accept either the PI lock or the runqueue lock class, check selected identity predicates for inherited locks before affinity reads and scx_select_cpu_dfl(), evaluate reached lockdep assertions, verify BTF entry flags (non-TRACING, KF_RCU, non-sleepable), check exit lock balance and absence of PI-lock double-acquisition, and verify AST binding to parameter `p` plus `ops_cpu_valid()`. The runtime test checks membership in `p->cpus_ptr` only for CPUs reported idle. The IRQ state, nesting, and wider CPU postconditions are outside those checks.

<a name="1-results"></a>
## 1. Results

| kfunc | Inv1 · DSQ iterator snapshot | Inv2 · Destroyed custom DSQs stay empty | Inv3 · pi_lock and affinity in default CPU selection |
| --- | --- | --- | --- |
| `__scx_bpf_dsq_insert_vtime` | [HOLDS](#evidence-__scx_bpf_dsq_insert_vtime) | [HOLDS](#evidence-__scx_bpf_dsq_insert_vtime) | N/A |
| `__scx_bpf_select_cpu_and` | N/A | N/A | [HOLDS + RUNTIME](#evidence-__scx_bpf_select_cpu_and) |
| `bpf_iter_scx_dsq_destroy` | N/A | [HOLDS](#evidence-bpf_iter_scx_dsq_destroy) | N/A |
| `bpf_iter_scx_dsq_new` | [HOLDS](#evidence-bpf_iter_scx_dsq_new) | [HOLDS](#evidence-bpf_iter_scx_dsq_new) | N/A |
| `bpf_iter_scx_dsq_next` | [HOLDS](#evidence-bpf_iter_scx_dsq_next) | [HOLDS](#evidence-bpf_iter_scx_dsq_next) | N/A |
| `scx_bpf_cpu_curr` | N/A | N/A | N/A |
| `scx_bpf_cpu_node` | N/A | N/A | N/A |
| `scx_bpf_cpu_rq` | N/A | N/A | N/A |
| `scx_bpf_cpuperf_cap` | N/A | N/A | N/A |
| `scx_bpf_cpuperf_cur` | N/A | N/A | N/A |
| `scx_bpf_cpuperf_set` | N/A | N/A | N/A |
| `scx_bpf_create_dsq` | N/A | [HOLDS](#evidence-scx_bpf_create_dsq) | N/A |
| `scx_bpf_destroy_dsq` | N/A | [HOLDS](#evidence-scx_bpf_destroy_dsq) | N/A |
| `scx_bpf_dispatch_cancel` | [HOLDS](#evidence-scx_bpf_dispatch_cancel) | [HOLDS](#evidence-scx_bpf_dispatch_cancel) | N/A |
| `scx_bpf_dispatch_nr_slots` | N/A | N/A | N/A |
| `scx_bpf_dsq_insert` | [HOLDS](#evidence-scx_bpf_dsq_insert) | [HOLDS](#evidence-scx_bpf_dsq_insert) | N/A |
| `scx_bpf_dsq_insert___v2` | [HOLDS](#evidence-scx_bpf_dsq_insert___v2) | [HOLDS](#evidence-scx_bpf_dsq_insert___v2) | N/A |
| `scx_bpf_dsq_insert_vtime` | [HOLDS](#evidence-scx_bpf_dsq_insert_vtime) | [HOLDS](#evidence-scx_bpf_dsq_insert_vtime) | N/A |
| `scx_bpf_dsq_move` | [HOLDS](#evidence-scx_bpf_dsq_move) | [HOLDS](#evidence-scx_bpf_dsq_move) | [HOLDS](#evidence-scx_bpf_dsq_move) |
| `scx_bpf_dsq_move_set_slice` | N/A | N/A | N/A |
| `scx_bpf_dsq_move_set_vtime` | N/A | N/A | N/A |
| `scx_bpf_dsq_move_to_local` | [HOLDS](#evidence-scx_bpf_dsq_move_to_local) | [HOLDS](#evidence-scx_bpf_dsq_move_to_local) | [HOLDS](#evidence-scx_bpf_dsq_move_to_local) |
| `scx_bpf_dsq_move_to_local___v2` | [HOLDS](#evidence-scx_bpf_dsq_move_to_local___v2) | [HOLDS](#evidence-scx_bpf_dsq_move_to_local___v2) | [HOLDS](#evidence-scx_bpf_dsq_move_to_local___v2) |
| `scx_bpf_dsq_move_vtime` | [HOLDS](#evidence-scx_bpf_dsq_move_vtime) | [HOLDS](#evidence-scx_bpf_dsq_move_vtime) | [HOLDS](#evidence-scx_bpf_dsq_move_vtime) |
| `scx_bpf_dsq_nr_queued` | N/A | [HOLDS](#evidence-scx_bpf_dsq_nr_queued) | N/A |
| `scx_bpf_dsq_peek` | N/A | [HOLDS](#evidence-scx_bpf_dsq_peek) | N/A |
| `scx_bpf_dsq_reenq` | [HOLDS](#evidence-scx_bpf_dsq_reenq) | [HOLDS](#evidence-scx_bpf_dsq_reenq) | N/A |
| `scx_bpf_dump_bstr` | N/A | N/A | N/A |
| `scx_bpf_error_bstr` | N/A | N/A | N/A |
| `scx_bpf_events` | N/A | N/A | N/A |
| `scx_bpf_exit_bstr` | N/A | N/A | N/A |
| `scx_bpf_get_idle_cpumask` | N/A | N/A | N/A |
| `scx_bpf_get_idle_cpumask_node` | N/A | N/A | N/A |
| `scx_bpf_get_idle_smtmask` | N/A | N/A | N/A |
| `scx_bpf_get_idle_smtmask_node` | N/A | N/A | N/A |
| `scx_bpf_get_online_cpumask` | N/A | N/A | N/A |
| `scx_bpf_get_possible_cpumask` | N/A | N/A | N/A |
| `scx_bpf_kick_cpu` | N/A | N/A | N/A |
| `scx_bpf_locked_rq` | N/A | N/A | N/A |
| `scx_bpf_now` | N/A | N/A | N/A |
| `scx_bpf_nr_cpu_ids` | N/A | N/A | N/A |
| `scx_bpf_nr_node_ids` | N/A | N/A | N/A |
| `scx_bpf_pick_any_cpu` | N/A | N/A | N/A |
| `scx_bpf_pick_any_cpu_node` | N/A | N/A | N/A |
| `scx_bpf_pick_idle_cpu` | N/A | N/A | N/A |
| `scx_bpf_pick_idle_cpu_node` | N/A | N/A | N/A |
| `scx_bpf_put_cpumask` | N/A | N/A | N/A |
| `scx_bpf_put_idle_cpumask` | N/A | N/A | N/A |
| `scx_bpf_reenqueue_local` | [HOLDS](#evidence-scx_bpf_reenqueue_local) | [HOLDS](#evidence-scx_bpf_reenqueue_local) | N/A |
| `scx_bpf_reenqueue_local___v2` | [HOLDS](#evidence-scx_bpf_reenqueue_local___v2) | [HOLDS](#evidence-scx_bpf_reenqueue_local___v2) | N/A |
| `scx_bpf_select_cpu_and` | N/A | N/A | [**VIOLATED + RUNTIME**](#evidence-scx_bpf_select_cpu_and) |
| `scx_bpf_select_cpu_dfl` | N/A | N/A | [HOLDS + RUNTIME](#evidence-scx_bpf_select_cpu_dfl) |
| `scx_bpf_sub_dispatch` | [HOLDS](#evidence-scx_bpf_sub_dispatch) | [HOLDS](#evidence-scx_bpf_sub_dispatch) | [HOLDS](#evidence-scx_bpf_sub_dispatch) |
| `scx_bpf_task_cgroup` | N/A | N/A | N/A |
| `scx_bpf_task_cpu` | N/A | N/A | N/A |
| `scx_bpf_task_running` | N/A | N/A | N/A |
| `scx_bpf_task_set_dsq_vtime` | N/A | N/A | N/A |
| `scx_bpf_task_set_slice` | N/A | N/A | N/A |
| `scx_bpf_test_and_clear_cpu_idle` | N/A | N/A | N/A |

### Summary

| Invariant | HOLDS | VIOLATED | N/A | Runtime required |
| --- | ---: | ---: | ---: | ---: |
| Inv1 | 15 | 0 | 44 | 0 |
| Inv2 | 20 | 0 | 39 | 0 |
| Inv3 | 7 | 1 | 51 | 3 |

| Verdict | Meaning |
| --- | --- |
| HOLDS | Applicable static checks passed or had explicit exemptions within the analysis model and its stated assumptions. |
| VIOLATED | A static check failed. |
| N/A | Scope analysis found no applicable direct or deferred effect or expected entry point. |
| + RUNTIME | An independent property requires runtime validation. This column overlaps the static outcomes. |

<a name="2-findings"></a>
## 2. Findings

**1 violation**. Each entry explains one distinct failure or exception. Follow the kfunc links for the other checks on each path.

<a name="finding-v1"></a>
### V1 — Missing task lock

**VIOLATED** · Inv3 · Rule [3.3](#rule-3-3) · [`scx_bpf_select_cpu_and`](#evidence-scx_bpf_select_cpu_and)

**Analyzer evidence** — lockdep requires rq.__lock or task_struct.pi_lock.

**Site** `scx_task_sched ext_internal.h:1396` · **Required** `rq.__lock` or `task_struct.pi_lock` · **Witness** Representative call chain `scx_bpf_select_cpu_and` → `scx_task_sched`

| Check | Context | Held |
| --- | --- | --- |
| FAIL | syscall, unlocked | `rcu` |
| OK | rq_locked | `rcu`, `rq.__lock` |
| OK | select_cpu | `rcu`, `task_struct.pi_lock` |

**Recorded VM evidence (2026-12-10)** — The syscall case of `p7_sub_select_cpu` triggered the lockdep warning at `ext_internal.h:1398` on the recorded VM build. [Runtime log and context](09-runtime.md#j31-confirmed-p7_sub_select_cpu)

<a name="3-rules"></a>
## 3. Rules

Rules describe the checks evaluated by the analyzer. The formal statements include the wider kernel properties. Structural checks inspect shared scheduler code once and apply to every relevant kfunc.

### Inv1 — DSQ iterator snapshot

| Rule | Type | Check |
| --- | --- | --- |
| <a name="rule-1-1"></a>1.1 | LockAt | Checks the DSQ lock class at enqueue stamp writes. On paths with dispatch_enqueue’s is_local flag set, checks the runqueue lock class instead. |
| <a name="rule-1-2"></a>1.2 | LockAt | Checks the DSQ lock class at the reads of cursor->priv and p->scx.dsq_seq, in the iterator step and in nldsq_cursor_lost_task(). |
| <a name="rule-1-3"></a>1.3 | Structural | Looks for a READ_ONCE snapshot read of dsq->seq and scans for later assignments to cursor->priv. |
| <a name="rule-1-4"></a>1.4 | Structural | Checks that recognized call sources assigned to the iterator’s queue come from find_user_dsq(). |
| <a name="rule-1-5"></a>1.5 | Structural | Checks the comparison u32_before(cursor->priv, p->scx.dsq_seq): argument order, not negated or neutralised, as the loop condition of the iterator step and as a return-true condition of nldsq_cursor_lost_task(). |
| <a name="rule-1-6"></a>1.6 | Structural | Checks that the iterator step moves the cursor next to the returned task: list_move_tail() on a reverse walk, list_move() on a forward walk, with rev read from SCX_DSQ_ITER_REV. |
| <a name="rule-1-7"></a>1.7 | Structural | Checks that dsq->seq is only written as dsq->seq + 1 and that p->scx.dsq_seq copies the incremented dsq->seq of the same queue. |

<a name="structural-inv1"></a>
#### Shared Inv1 evidence

| Rule | Status | Location | Evidence |
| --- | --- | --- | --- |
| [1.3](#rule-1-3) | OK | `all scheduler code` | no code assigns cursor->priv afterwards: the snapshot cannot move |
| [1.3](#rule-1-3) | OK | `bpf_iter_scx_dsq_new ext.c:9061` | cursor.priv is taken once, with READ_ONCE(dsq->seq) (INIT_DSQ_LIST_CURSOR) |
| [1.4](#rule-1-4) | OK | `bpf_iter_scx_dsq_new ext.c:9048, ext.c:9057` | the iterator's DSQ comes from find_user_dsq(): never a local DSQ |
| [1.5](#rule-1-5) | OK | `nldsq_cursor_lost_task ext.c:684` | Found a `u32_before()` call on a source line that reads `cursor->priv` and `p->scx.dsq_seq` |
| [1.5](#rule-1-5) | OK | `nldsq_cursor_next_task ext.c:646` | Found a `u32_before()` call on a source line that reads `cursor->priv` and `p->scx.dsq_seq` |
| [1.6](#rule-1-6) | OK | `nldsq_cursor_next_task ext.c:649` | Found a `list_move()` or `list_move_tail()` call on a source line that references `cursor` |
| [1.6](#rule-1-6) | OK | `nldsq_cursor_next_task ext.c:650` | Found a `list_move()` or `list_move_tail()` call on a source line that references `cursor` |
| [1.6](#rule-1-6) | OK | `nldsq_cursor_next_task ext.c:652` | Found a `list_move()` or `list_move_tail()` call on a source line that references `cursor` |
| [1.7](#rule-1-7) | OK | `dispatch_enqueue ext.c:1610` | the DSQ counter only grows by one: dsq->seq = dsq->seq + 1 |
| [1.7](#rule-1-7) | OK | `dispatch_enqueue ext.c:1611` | the task's stamp is the counter just incremented: p->scx.dsq_seq = dsq->seq |

### Inv2 — Destroyed custom DSQs stay empty

**Conditional verdict — HOLDS under the stated assumptions.**

#### Proof assumptions

- <a name="inv2-assumption-a1"></a>**A1** — Each custom DSQ has fewer than 2^32 simultaneously linked real tasks.
- <a name="inv2-assumption-a2"></a>**A2** — Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership.
- <a name="inv2-assumption-a3"></a>**A3** — Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise.
- <a name="inv2-assumption-a4"></a>**A4** — The proof covers the bundled typed scheduler effects and the modeled kernel primitives. Effects outside that model do not bypass the checked writes or corrupt the relevant fields or links.

| Rule | Type | Check | Verdict | Rule-specific assumptions |
| --- | --- | --- | --- | --- |
| <a name="rule-R1"></a>R1 | Structural | Initialize a fresh custom queue before publication. | HOLDS |  |
| <a name="rule-R2"></a>R2 | Structural | Pair real membership changes with count changes. | HOLDS | [A1](#inv2-assumption-a1), [A2](#inv2-assumption-a2) |
| <a name="rule-R3"></a>R3 | Structural | Check zero count and set INVALID under the same lock hold after unlink. | HOLDS |  |
| <a name="rule-R4"></a>R4 | Structural | Keep invalidation permanent for the allocation. | HOLDS |  |
| <a name="rule-R5"></a>R5 | Structural | Validate and update a custom destination in one lock hold. | HOLDS |  |
| <a name="rule-R6"></a>R6 | Structural | Redirect every invalid-destination update to the replacement. | HOLDS |  |
| <a name="rule-R7"></a>R7 | Structural | Account for membership and count mutations in the bundled typed model. | HOLDS | [A4](#inv2-assumption-a4) |
| <a name="rule-R8"></a>R8 | Structural | Preserve real-task emptiness in deferred re-enqueue of a live queue. | HOLDS |  |
| <a name="rule-R9"></a>R9 | Structural | Establish reclamation and reader lifetime premises. | HOLDS | [A3](#inv2-assumption-a3) |

**Arm64 VM (2026-12-10).** `p7_inuse` observed refusal of nonempty destruction and `p7_gone` observed a lookup miss after removal.

**x86_64 VM (2026-12-13).** All three cases passed, including `p7_reuse`: the recreated queue went from zero to one task before the move. The scheduler sources match the analyzed ones byte for byte. [Case results and run conditions](09-runtime.md#inv2-p7_destroy_dsq)

<a name="structural-inv2"></a>
#### Shared Inv2 evidence

| Rule | Status | Location | Witness | Evidence |
| --- | --- | --- | --- | --- |
| [R1](#rule-R1) | OK | `init_dsq ext.c:4581` |  | Full zero initialization clears nr and the priority root, then initializes the list and ID |
| [R1](#rule-R1) | OK | `scx_bpf_create_dsq ext.c:8766` |  | Every hash publication follows successful initialization of the fresh allocation with a custom ID |
| [R2](#rule-R2) | OK | `bpf_iter_scx_dsq_new ext.c:9031`, `bypass_lb_cpu ext.c:5125` (+1 equivalent sites) |  | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK | `consume_dispatch_q ext.c:2512` |  | Consumption gets a nonnull real task from the same locked queue before either remove path |
| [R2](#rule-R2) | OK | `consume_remote_task ext.c:2426` |  | Remote consumption passes the selected task and source queue to the locked transfer helper |
| [R2](#rule-R2) | OK | `dispatch_dequeue ext.c:1668` |  | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK | `dispatch_dequeue_locked ext.c:1725` |  | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK | `dispatch_enqueue ext.c:1518` |  | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK | `dispatch_enqueue ext.c:1518` |  | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls |
| [R2](#rule-R2) | OK | `dsq_dec_nr ext.c:1405` |  | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK | `dsq_inc_nr ext.c:1367` |  | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK | `dsq_inc_nr ext.c:1370` |  | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK | `enqueue_task_scx ext.c:2023` |  | The standard enqueue hook skips an already queued task and publishes the runnable flag before dispatch |
| [R2](#rule-R2) | OK | `finish_dispatch ext.c:2681` |  | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R2](#rule-R2) | OK | `kernel/exit.c:738–780,988–1019; kernel/sched/ext_internal.h:132–143` | Source review | The initial-namespace PID ceiling bounds reserved IDs. Exit can release a PID before the task's final switch, and SCX_OPS_ENQ_EXITING permits enqueue of these tasks. The PID ceiling alone therefore cannot supply a bound on DSQ membership |
| [R2](#rule-R2) | OK | `kernel/sched/ext.c:1766–1794,1918–1968,2690–2746` | Source review | Direct dispatch records a verdict for the enqueue task. Buffered dispatch claims a matching QUEUED task before submitting it. These gates support the detached-task contract at enqueue. The caller supplies the link-state precondition |
| [R2](#rule-R2) | OK | `kernel/sched/ext.c:2073–2146,2166–2198,2965–2975` | Source review | Normal dequeue and task selection settle BPF ownership before detaching the task. The dequeue path cancels a queued claim or waits for dispatch to finish. This supports the task-rq ownership contract used by dispatch_dequeue |
| [R2](#rule-R2) | OK | `per-queue count bound` |  | The proof assumes the number of simultaneously linked real tasks in any custom DSQ is less than 2^32 |
| [R2](#rule-R2) | OK | `reenq_local ext.c:4036` |  | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK | `scx_dsq_move ext.c:8344` |  | The iterator move passes the revalidated task and same locked source to the move helper |
| [R2](#rule-R2) | OK | `task_unlink_from_dsq ext.c:1646` |  | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R2](#rule-R2) | OK | `unlink_dsq_and_lock_src_rq ext.c:2406` |  | Remote transfer unlinks and decrements before setting holding_cpu and releasing the queue lock |
| [R3](#rule-R3) | OK | `destroy_dsq ext.c:4648` |  | Only zero-count and successful-unlink paths reach INVALID, in the same queue-lock hold |
| [R4](#rule-R4) | OK | `scx_bpf_create_dsq ext.c:8766` |  | The typed identity inventory finds initialization and invalidation as the only ID writers, with creation the only custom initializer and publisher. R1 establishes freshness and R3 establishes INVALID |
| [R5](#rule-R5) | OK | `dispatch_enqueue ext.c:1518` |  | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK | `dispatch_enqueue ext.c:1518` |  | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK | `__scx_bpf_dsq_insert_vtime`, `scx_bpf_dsq_insert` (+2 equivalent sites) |  | Field-mediated request to direct_dispatch and onward to guarded enqueue |
| [R7](#rule-R7) | OK | `__scx_bpf_dsq_insert_vtime`, `scx_bpf_dsq_insert` (+2 equivalent sites) |  | Field-mediated request to flush_dispatch_buf and onward to guarded enqueue |
| [R7](#rule-R7) | OK | `move_local_task_to_local_dsq ext.c:2248` |  | The alternate writer links and counts only in embedded runqueue-local storage |
| [R7](#rule-R7) | OK | `move_task_between_dsqs ext.c:2458` |  | Nonlocal moves detach and unlock the source before guarded insertion. The same-DSQ case follows this order too |
| [R7](#rule-R7) | OK | `scheduler` |  | Classified direct, aggregate, and typed pointer effects in the scheduler TUs (built-in local writer 2, checked membership operation 7, count helper 3, cursor only 8, paired field store 8, priority node clear 2, private initialization 4, removal caller 8, staging list 5, standalone task-iterator cursor initialization 1) |
| [R7](#rule-R7) | OK | `scheduler` |  | The typed scan sees writes through scheduler-typed expressions and recognized field-address aliases. The proof assumes no untyped cast, opaque callee or code outside the bundled units writes these fields or links |
| [R7](#rule-R7) | OK | `scx_bpf_dsq_move`, `scx_bpf_dsq_move_vtime` |  | Iterator move reaches the remove/unlock/insert protocol |
| [R8](#rule-R8) | OK | `nldsq_cursor_lost_task ext.c:673` |  | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK | `nldsq_cursor_next_task ext.c:629` |  | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK | `nldsq_next_task ext.c:582` |  | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK | `reenq_user ext.c:4158` |  | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK | `bpf_iter_scx_dsq_destroy` |  | Observed verifier-facing annotations KF_ITER_DESTROY |
| [R9](#rule-R9) | OK | `bpf_iter_scx_dsq_new` |  | Observed verifier-facing annotations KF_ITER_NEW, KF_RCU_PROTECTED |
| [R9](#rule-R9) | OK | `bpf_iter_scx_dsq_next` |  | Observed verifier-facing annotations KF_ITER_NEXT |
| [R9](#rule-R9) | OK | `destroy_dsq ext.c:4648` |  | Invalidation hands the queue to the IRQ free list. Destroy itself spans lookup through final unlock with RCU |
| [R9](#rule-R9) | OK | `exit_dsq ext.c:4626` |  | Pending-node cleanup is guarded and precedes release of the per-CPU backing storage |
| [R9](#rule-R9) | OK | `free_dsq_irq_workfn ext.c:4637` |  | The worker starts from the detached free list and registers the embedded per-queue RCU head |
| [R9](#rule-R9) | OK | `free_dsq_rcufn ext.c:4629` |  | The RCU callback cleans up and frees the DSQ containing its RCU head |
| [R9](#rule-R9) | OK | `kernel/bpf/verifier.c:17626,13149; kernel/bpf/trampoline.c:1272–1290` | Source review | The verifier rejects an unprotected KF_RCU_PROTECTED constructor or peek call. DSQ kfuncs are outside the BPF spinlock call allowlist. Sleepable execution needs explicit BPF RCU protection and non-sleepable struct_ops is bracketed by trampoline RCU |
| [R9](#rule-R9) | OK | `kernel/bpf/verifier.c:946–972,1034–1065,13110–13127` | Source review | The constructor marks protected iterator slots MEM_RCU. The last explicit RCU unlock marks those STACK_ITER slots untrusted. The common iterator argument validator rejects them, including next, destroy and __iter move arguments |
| [R9](#rule-R9) | OK | `kernel/irq_work.c:76–158,210–242; arch/arm64/kernel/smp.c:857–861,991–993` | Source review | The same-CPU IRQ-work path puts hard work on raised_list and requests IPI_IRQ_WORK. The ARM64 handler drains the list with IRQs disabled. Queuing publishes work; it does not synchronously enter the consumer or take a reference on the DSQ |
| [R9](#rule-R9) | OK | `kernel/rcu/tree.c:3193–3230; kernel/rcu/tree_plugin.h:306–369` | Source review | The reclamation callback follows the pre-existing RCU readers. A later IRQ-disabled consumer is a read-side section, but it must have an ordering relationship with this grace period for that period to protect its final use |
| [R9](#rule-R9) | OK | `kernel/sched/core.c:3705–3738,7192–7194; kernel/sched/ext.c:1176–1213` | Source review | The wakeup hook is called from task activation and the normal balance callback runs before the scheduler's IRQ-restoring unlock. This supplies a read-side region when the request and drain belong to that same protected activation. Pending-list coalescing alone does not associate an arbitrary request with that activation |
| [R9](#rule-R9) | OK | `kernel/sched/core.c:644–669,2153–2175; kernel/sched/ext.c:1818–1869` | Source review | The direct-dispatch route inherits the task runqueue lock, which disables preemption, and keeps that protection through custom destination lookup and insertion. The deferred-local branch handles a built-in destination |
| [R9](#rule-R9) | OK | `kernel/sched/core.c:7043; kernel/sched/ext.c:2848,8530,8668–8691` | Source review | The balance route enters dispatch with IRQs disabled. The other buffered-flush entry is move-to-local inside its explicit RCU guard. Nested sub-dispatch supplies its own RCU guard. A runqueue lock switch in the flush does not end these regions |
| [R9](#rule-R9) | OK | `kernel/sched/ext.c:2406–2444,8520–8547; kernel/sched/core.c:2209–2224` | Source review | The only custom source of remote consumption comes from move-to-local's explicit RCU region. The transfer retains that region while waiting for the source task rq. With R2's ownership and same-task rq contract, either the transfer deactivates the task and clears the old owner, or the competing dequeuer clears it under that rq. This bridges a dequeuer's protected read of the old owner after the last unlink. The conclusion depends on the remaining R2 ownership obligation |
| [R9](#rule-R9) | OK | `process_deferred_reenq_users ext.c:4229` |  | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue |
| [R9](#rule-R9) | OK | `process_deferred_reenq_users ext.c:4259` |  | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK | `scx_bpf_dsq_move_to_local___v2 ext.c:8532` |  | The move-to-local lookup and consumption call are inside the same explicit RCU guard |
| [R9](#rule-R9) | OK | `scx_bpf_dsq_nr_queued ext.c:8963` |  | The count query keeps preemption disabled from lookup through its last custom DSQ read |
| [R9](#rule-R9) | OK | `scx_bpf_dsq_peek` |  | Observed verifier-facing annotations KF_RCU_PROTECTED |
| [R9](#rule-R9) | OK | `scx_bpf_dsq_reenq ext.c:9180` |  | The producer's preemption guard spans the lookup and registration of the deferred request |
| [R9](#rule-R9) | OK | `scx_dsq_move ext.c:8344` |  | Iterator move protects its destination lookup and move call with local IRQ disable. The source is a retained iterator pointer |

### Inv3 — pi_lock and affinity in default CPU selection

| Rule | Type | Check |
| --- | --- | --- |
| <a name="rule-3-1"></a>3.1 | LockAt | Checks for the PI lock or runqueue lock class at reads of p->cpus_ptr and p->nr_cpus_allowed. |
| <a name="rule-3-2"></a>3.2 | FlagAt | At matching affinity reads and the scx_select_cpu_dfl() call in select_cpu_from_kfunc(), checks the task-argument validation flag in select_cpu and the runqueue equality flag in rq_locked. |
| <a name="rule-3-3"></a>3.3 | Lockdep | Checks the required lock-class alternatives at reached lockdep assertions that name the PI lock. |
| <a name="rule-3-4"></a>3.4 | Runtime | Tests whether a CPU reported idle is in p->cpus_ptr. |
| <a name="rule-3-5"></a>3.5 | Structural | Checks select_cpu kfunc registration metadata: excluded from BPF_PROG_TYPE_TRACING, marked KF_RCU, and not KF_SLEEPABLE. |
| <a name="rule-3-6"></a>3.6 | LockDiscipline | Checks that select_cpu kfuncs preserve their entry lockset on all exits, have no unlock anomalies, and never double-acquire task_struct.pi_lock. |
| <a name="rule-3-7"></a>3.7 | Structural | Checks the AST of select_cpu_from_kfunc() so all three locking cases bind to parameter p and ops_cpu_valid() validates prev_cpu before affinity reads. |

**Recorded VM test for [3.4](#rule-3-4) (2026-12-10)** — `p7_select_cpu_affinity` observed 96,691 idle returns from the selectors tested in `ops.select_cpu()`, with zero outside `p->cpus_ptr`. [Runtime conditions and sample](09-runtime.md#rule-34-p7_select_cpu_affinity)

<a name="structural-inv3"></a>
#### Shared Inv3 evidence

| Rule | Status | Location | Evidence |
| --- | --- | --- | --- |
| [3.5](#rule-3-5) | OK | `__scx_bpf_select_cpu_and`, `scx_bpf_select_cpu_dfl` | progs=[STRUCT_OPS, SYSCALL] (not TRACING), flags=[KF_IMPLICIT_ARGS, KF_RCU] (KF_RCU, non-sleepable) |
| [3.5](#rule-3-5) | OK | `scx_bpf_select_cpu_and` | progs=[STRUCT_OPS, SYSCALL] (not TRACING), flags=[KF_RCU] (KF_RCU, non-sleepable) |
| [3.7](#rule-3-7) | OK | `select_cpu_from_kfunc ext_idle.c:920` | validates `prev_cpu` via ops_cpu_valid() before reading affinity |
| [3.7](#rule-3-7) | OK | `select_cpu_from_kfunc ext_idle.c:941` | case 1 checks scx_kf_arg_task_ok(..., p) on parameter `p` |
| [3.7](#rule-3-7) | OK | `select_cpu_from_kfunc ext_idle.c:943` | case 1 asserts lockdep_assert_held(&p->pi_lock) |
| [3.7](#rule-3-7) | OK | `select_cpu_from_kfunc ext_idle.c:945` | case 2 compares task_rq(p) against scx_locked_rq() |
| [3.7](#rule-3-7) | OK | `select_cpu_from_kfunc ext_idle.c:948` | case 3 acquires &p->pi_lock on parameter `p` |
| [3.7](#rule-3-7) | OK | `select_cpu_from_kfunc ext_idle.c:970` | case 3 releases &p->pi_lock on parameter `p` |

<a name="4-evidence-by-kfunc"></a>
## 4. Evidence by kfunc

Call chains are representative witnesses. Lock names denote classes unless a rule checks object identity.

<a name="evidence-__scx_bpf_dsq_insert_vtime"></a>
### `__scx_bpf_dsq_insert_vtime`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `direct_dispatch`, `do_enqueue_task`, `flush_dispatch_buf`, `process_ddsp_deferred_locals`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `__scx_bpf_dsq_insert_vtime` | Field-mediated request to direct_dispatch and onward to guarded enqueue |
| [R7](#rule-R7) | OK |  | `__scx_bpf_dsq_insert_vtime` | Field-mediated request to flush_dispatch_buf and onward to guarded enqueue |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-__scx_bpf_select_cpu_and"></a>
### `__scx_bpf_select_cpu_and`

Inv1 N/A · Inv2 N/A · **Inv3 HOLDS + RUNTIME**

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `scx_select_cpu_dfl ext_idle.c:461`, `scx_select_cpu_dfl ext_idle.c:471` (+3 equivalent sites) | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `task_affinity_all ext_idle.c:413` | read task_struct.nr_cpus_allowed needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:965` | call scx_select_cpu_dfl after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:965` | call scx_select_cpu_dfl after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.3](#rule-3-3) | OK | select_cpu · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:943` | lockdep requires task_struct.pi_lock<br>Required `task_struct.pi_lock` |
| [3.6](#rule-3-6) | OK |  | `__scx_bpf_select_cpu_and` | preserves entry lockset on all exits, no unlock anomalies, and never double-acquires task_struct.pi_lock |
| [3.5](#rule-3-5), [3.7](#rule-3-7) | OK | Shared |  | [Inv3 structural evidence](#structural-inv3) |
| [3.4](#rule-3-4) | RUNTIME |  |  | Tests whether a CPU reported idle is in p->cpus_ptr. Test `tests/runtime/p7_select_cpu_affinity`. |

[Back to results](#1-results)

<a name="evidence-bpf_iter_scx_dsq_destroy"></a>
### `bpf_iter_scx_dsq_destroy`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [R9](#rule-R9) | OK |  | `bpf_iter_scx_dsq_destroy` | Observed verifier-facing annotations KF_ITER_DESTROY |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-bpf_iter_scx_dsq_new"></a>
### `bpf_iter_scx_dsq_new`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `bpf_iter_scx_dsq_new ext.c:9031` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R9](#rule-R9) | OK |  | `bpf_iter_scx_dsq_new` | Observed verifier-facing annotations KF_ITER_NEW, KF_RCU_PROTECTED |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-bpf_iter_scx_dsq_next"></a>
### `bpf_iter_scx_dsq_next`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.2](#rule-1-2) | OK | rq_locked · held `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | rq_locked · held `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R9](#rule-R9) | OK |  | `bpf_iter_scx_dsq_next` | Observed verifier-facing annotations KF_ITER_NEXT |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_create_dsq"></a>
### `scx_bpf_create_dsq`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [R1](#rule-R1) | OK |  | `init_dsq ext.c:4581` | Full zero initialization clears nr and the priority root, then initializes the list and ID |
| [R1](#rule-R1) | OK |  | `scx_bpf_create_dsq ext.c:8766` | Every hash publication follows successful initialization of the fresh allocation with a custom ID |
| [R4](#rule-R4) | OK |  | `scx_bpf_create_dsq ext.c:8766` | The typed identity inventory finds initialization and invalidation as the only ID writers, with creation the only custom initializer and publisher. R1 establishes freshness and R3 establishes INVALID |
| [R9](#rule-R9) | OK |  | `exit_dsq ext.c:4626` | Pending-node cleanup is guarded and precedes release of the per-CPU backing storage |
| [R2](#rule-R2), [R3](#rule-R3), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_destroy_dsq"></a>
### `scx_bpf_destroy_dsq`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [R3](#rule-R3) | OK |  | `destroy_dsq ext.c:4648` | Only zero-count and successful-unlink paths reach INVALID, in the same queue-lock hold |
| [R9](#rule-R9) | OK |  | `destroy_dsq ext.c:4648` | Invalidation hands the queue to the IRQ free list. Destroy itself spans lookup through final unlock with RCU |
| [R1](#rule-R1), [R2](#rule-R2), [R4](#rule-R4), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dispatch_cancel"></a>
### `scx_bpf_dispatch_cancel`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `flush_dispatch_buf`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_insert"></a>
### `scx_bpf_dsq_insert`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `direct_dispatch`, `do_enqueue_task`, `flush_dispatch_buf`, `process_ddsp_deferred_locals`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_insert`, `scx_bpf_dsq_insert___v2` | Field-mediated request to direct_dispatch and onward to guarded enqueue |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_insert`, `scx_bpf_dsq_insert___v2` | Field-mediated request to flush_dispatch_buf and onward to guarded enqueue |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_insert___v2"></a>
### `scx_bpf_dsq_insert___v2`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `direct_dispatch`, `do_enqueue_task`, `flush_dispatch_buf`, `process_ddsp_deferred_locals`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_insert___v2` | Field-mediated request to direct_dispatch and onward to guarded enqueue |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_insert___v2` | Field-mediated request to flush_dispatch_buf and onward to guarded enqueue |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_insert_vtime"></a>
### `scx_bpf_dsq_insert_vtime`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `direct_dispatch`, `do_enqueue_task`, `flush_dispatch_buf`, `process_ddsp_deferred_locals`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_insert_vtime` | Field-mediated request to direct_dispatch and onward to guarded enqueue |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_insert_vtime` | Field-mediated request to flush_dispatch_buf and onward to guarded enqueue |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_move"></a>
### `scx_bpf_dsq_move`

**Inv1 HOLDS** · **Inv2 HOLDS** · **Inv3 HOLDS**

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `scx_dsq_move ext.c:8344` | The iterator move passes the revalidated task and same locked source to the move helper |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `move_local_task_to_local_dsq ext.c:2248` | The alternate writer links and counts only in embedded runqueue-local storage |
| [R7](#rule-R7) | OK |  | `move_task_between_dsqs ext.c:2458` | Nonlocal moves detach and unlock the source before guarded insertion. The same-DSQ case follows this order too |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_move` | Iterator move reaches the remove/unlock/insert protocol |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK |  | `scx_dsq_move ext.c:8344` | Iterator move protects its destination lookup and move call with local IRQ disable. The source is a retained iterator pointer |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked, syscall, unlocked · held `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_move_to_local"></a>
### `scx_bpf_dsq_move_to_local`

**Inv1 HOLDS** · **Inv2 HOLDS** · **Inv3 HOLDS**

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `consume_dispatch_q ext.c:2512` | Consumption gets a nonnull real task from the same locked queue before either remove path |
| [R2](#rule-R2) | OK |  | `consume_remote_task ext.c:2426` | Remote consumption passes the selected task and source queue to the locked transfer helper |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R2](#rule-R2) | OK |  | `unlink_dsq_and_lock_src_rq ext.c:2406` | Remote transfer unlinks and decrements before setting holding_cpu and releasing the queue lock |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `move_local_task_to_local_dsq ext.c:2248` | The alternate writer links and counts only in embedded runqueue-local storage |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK |  | `scx_bpf_dsq_move_to_local___v2 ext.c:8532` | The move-to-local lookup and consumption call are inside the same explicit RCU guard |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_move_to_local___v2"></a>
### `scx_bpf_dsq_move_to_local___v2`

**Inv1 HOLDS** · **Inv2 HOLDS** · **Inv3 HOLDS**

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `consume_dispatch_q ext.c:2512` | Consumption gets a nonnull real task from the same locked queue before either remove path |
| [R2](#rule-R2) | OK |  | `consume_remote_task ext.c:2426` | Remote consumption passes the selected task and source queue to the locked transfer helper |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R2](#rule-R2) | OK |  | `unlink_dsq_and_lock_src_rq ext.c:2406` | Remote transfer unlinks and decrements before setting holding_cpu and releasing the queue lock |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `move_local_task_to_local_dsq ext.c:2248` | The alternate writer links and counts only in embedded runqueue-local storage |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK |  | `scx_bpf_dsq_move_to_local___v2 ext.c:8532` | The move-to-local lookup and consumption call are inside the same explicit RCU guard |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_move_vtime"></a>
### `scx_bpf_dsq_move_vtime`

**Inv1 HOLDS** · **Inv2 HOLDS** · **Inv3 HOLDS**

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `scx_dsq_move ext.c:8344` | The iterator move passes the revalidated task and same locked source to the move helper |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `move_local_task_to_local_dsq ext.c:2248` | The alternate writer links and counts only in embedded runqueue-local storage |
| [R7](#rule-R7) | OK |  | `move_task_between_dsqs ext.c:2458` | Nonlocal moves detach and unlock the source before guarded insertion. The same-DSQ case follows this order too |
| [R7](#rule-R7) | OK |  | `scx_bpf_dsq_move_vtime` | Iterator move reaches the remove/unlock/insert protocol |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK |  | `scx_dsq_move ext.c:8344` | Iterator move protects its destination lookup and move call with local IRQ disable. The source is a retained iterator pointer |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked, syscall, unlocked · held `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_nr_queued"></a>
### `scx_bpf_dsq_nr_queued`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [R9](#rule-R9) | OK |  | `scx_bpf_dsq_nr_queued ext.c:8963` | The count query keeps preemption disabled from lookup through its last custom DSQ read |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_peek"></a>
### `scx_bpf_dsq_peek`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [R9](#rule-R9) | OK |  | `scx_bpf_dsq_peek` | Observed verifier-facing annotations KF_RCU_PROTECTED |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R5](#rule-R5), [R6](#rule-R6), [R7](#rule-R7), [R8](#rule-R8), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_reenq"></a>
### `scx_bpf_dsq_reenq`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK |  | `scx_bpf_dsq_reenq ext.c:9180` | The producer's preemption guard spans the lookup and registration of the deferred request |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_reenqueue_local"></a>
### `scx_bpf_reenqueue_local`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `process_ddsp_deferred_locals`, `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_reenqueue_local___v2"></a>
### `scx_bpf_reenqueue_local___v2`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R9](#rule-R9) | OK |  | `scx_bpf_dsq_reenq ext.c:9180` | The producer's preemption guard spans the lookup and registration of the deferred request |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_select_cpu_and"></a>
### `scx_bpf_select_cpu_and`

Inv1 N/A · Inv2 N/A · **Inv3 VIOLATED + RUNTIME**

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `scx_select_cpu_dfl ext_idle.c:461`, `scx_select_cpu_dfl ext_idle.c:471` (+3 equivalent sites) | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `task_affinity_all ext_idle.c:413` | read task_struct.nr_cpus_allowed needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:965` | call scx_select_cpu_dfl after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:965` | call scx_select_cpu_dfl after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.3](#rule-3-3) | FAIL | syscall, unlocked · held `rcu` | `scx_task_sched ext_internal.h:1396` | [V1 · Missing task lock](#finding-v1)<br>Required `rq.__lock` or `task_struct.pi_lock` |
| [3.3](#rule-3-3) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu · held `rcu`, `task_struct.pi_lock` | `scx_task_sched ext_internal.h:1396` | lockdep requires rq.__lock or task_struct.pi_lock<br>Required `rq.__lock` or `task_struct.pi_lock` |
| [3.3](#rule-3-3) | OK | select_cpu · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:943` | lockdep requires task_struct.pi_lock<br>Required `task_struct.pi_lock` |
| [3.6](#rule-3-6) | OK |  | `scx_bpf_select_cpu_and` | preserves entry lockset on all exits, no unlock anomalies, and never double-acquires task_struct.pi_lock |
| [3.5](#rule-3-5), [3.7](#rule-3-7) | OK | Shared |  | [Inv3 structural evidence](#structural-inv3) |
| [3.4](#rule-3-4) | RUNTIME |  |  | Tests whether a CPU reported idle is in p->cpus_ptr. Test `tests/runtime/p7_select_cpu_affinity`. |

[Back to results](#1-results)

<a name="evidence-scx_bpf_select_cpu_dfl"></a>
### `scx_bpf_select_cpu_dfl`

Inv1 N/A · Inv2 N/A · **Inv3 HOLDS + RUNTIME**

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `scx_select_cpu_dfl ext_idle.c:461`, `scx_select_cpu_dfl ext_idle.c:471` (+3 equivalent sites) | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>select_cpu, syscall, unlocked · held `rcu`, `task_struct.pi_lock` | `task_affinity_all ext_idle.c:413` | read task_struct.nr_cpus_allowed needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:958` | read task_struct.nr_cpus_allowed after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:959`, `select_cpu_from_kfunc ext_idle.c:966` | read task_struct.cpus_ptr after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.2](#rule-3-2) | OK | rq_locked · `$eq:locked_rq=1` · held `rcu`, `rq.__lock` | `select_cpu_from_kfunc ext_idle.c:965` | call scx_select_cpu_dfl after task_rq(p) == scx_locked_rq()<br>Required `$eq:locked_rq` |
| [3.2](#rule-3-2) | OK | select_cpu · `$ret:scx_kf_arg_task_ok=1` · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:965` | call scx_select_cpu_dfl after scx_kf_arg_task_ok(p) returned true<br>Required `$ret:scx_kf_arg_task_ok` |
| [3.3](#rule-3-3) | OK | select_cpu · held `rcu`, `task_struct.pi_lock` | `select_cpu_from_kfunc ext_idle.c:943` | lockdep requires task_struct.pi_lock<br>Required `task_struct.pi_lock` |
| [3.6](#rule-3-6) | OK |  | `scx_bpf_select_cpu_dfl` | preserves entry lockset on all exits, no unlock anomalies, and never double-acquires task_struct.pi_lock |
| [3.5](#rule-3-5), [3.7](#rule-3-7) | OK | Shared |  | [Inv3 structural evidence](#structural-inv3) |
| [3.4](#rule-3-4) | RUNTIME |  |  | Tests whether a CPU reported idle is in p->cpus_ptr. Test `tests/runtime/p7_select_cpu_affinity`. |

[Back to results](#1-results)

<a name="evidence-scx_bpf_sub_dispatch"></a>
### `scx_bpf_sub_dispatch`

**Inv1 HOLDS** · **Inv2 HOLDS** · **Inv3 HOLDS**

**Deferred paths** — `process_deferred_reenq_locals`, `process_deferred_reenq_users`

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1610` | write scx_dispatch_q.seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.1](#rule-1-1) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs rq.__lock (is_local: local DSQ, protected by its rq lock (ext.c:1522))<br>Required `rq.__lock` |
| [1.1](#rule-1-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1611` | write sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:684` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [R2](#rule-R2) | OK |  | `consume_dispatch_q ext.c:2512` | Consumption gets a nonnull real task from the same locked queue before either remove path |
| [R2](#rule-R2) | OK |  | `consume_remote_task ext.c:2426` | Remote consumption passes the selected task and source queue to the locked transfer helper |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue ext.c:1668` | Regular dequeue skips the decrement for an in-flight remote transfer |
| [R2](#rule-R2) | OK |  | `dispatch_dequeue_locked ext.c:1725` | Locked dequeue unlinks once then clears ownership, with caller-supplied protection |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | Each FIFO or vtime update links one task, increments once and records ownership |
| [R2](#rule-R2) | OK |  | `dispatch_enqueue ext.c:1518` | The verified caller gates and reviewed handoffs support the task-local membership contract. The proof assumes its application at all covered enqueue and unlink calls. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. An old owner pointer during a transfer is not evidence of membership. |
| [R2](#rule-R2) | OK |  | `dsq_dec_nr ext.c:1405` | Every modeled path applies exactly one -1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1367` | Every modeled path applies exactly one +1 update to the passed queue's nr |
| [R2](#rule-R2) | OK |  | `dsq_inc_nr ext.c:1370` | The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32 |
| [R2](#rule-R2) | OK |  | `finish_dispatch ext.c:2681` | Buffered insertion requires the saved sequence and a successful atomic claim of the task |
| [R2](#rule-R2) | OK |  | `reenq_local ext.c:4036` | The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch |
| [R2](#rule-R2) | OK |  | `reenq_user ext.c:4158` | The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count |
| [R2](#rule-R2) | OK |  | `task_unlink_from_dsq ext.c:1646` | Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node |
| [R2](#rule-R2) | OK |  | `unlink_dsq_and_lock_src_rq ext.c:2406` | Remote transfer unlinks and decrements before setting holding_cpu and releasing the queue lock |
| [R5](#rule-R5) | OK |  | `dispatch_enqueue ext.c:1518` | Original custom destination effects follow a non-INVALID test in the same queue-lock hold |
| [R6](#rule-R6) | OK |  | `dispatch_enqueue ext.c:1518` | On the INVALID branch, all modeled destination effects act on the locked built-in replacement |
| [R7](#rule-R7) | OK |  | `move_local_task_to_local_dsq ext.c:2248` | The alternate writer links and counts only in embedded runqueue-local storage |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_lost_task ext.c:673` | Successful revalidation requires same-queue ownership, cursor age and no remote transfer |
| [R8](#rule-R8) | OK |  | `nldsq_cursor_next_task ext.c:629` | The cursor position seeds traversal. Every returned candidate comes from real-task selection |
| [R8](#rule-R8) | OK |  | `nldsq_next_task ext.c:582` | Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task |
| [R8](#rule-R8) | OK |  | `reenq_user ext.c:4158` | A live empty queue gives no candidate. The dequeue requires current locked membership, and re-enqueue runs after unlock through the ordinary enqueue decision |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4229` | The pending-list lock serializes acquisition and cleanup. The consumer uses the copied pointer after unlock. The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does not establish that pending work is consumed in a read-side region covered by this grace period. The open obligation is that cleanup excludes the pop or the queue stays live through the last use. R8 already establishes logical preservation on a live queue. Each relevant pointer and embedded-node use refers to the same live allocation through its last use. This permits pointers retained across invalidation. Deferred re-enqueue still has an open obligation to establish this premise. |
| [R9](#rule-R9) | OK |  | `process_deferred_reenq_users ext.c:4259` | The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard |
| [R1](#rule-R1), [R2](#rule-R2), [R3](#rule-R3), [R4](#rule-R4), [R7](#rule-R7), [R9](#rule-R9) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)
