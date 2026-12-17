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

**Recorded VM evidence (2026-12-10)** — The syscall case of `p7_sub_select_cpu` triggered the lockdep warning at `ext_internal.h:1398` on the recorded VM build. Test: `tests/runtime/p7_sub_select_cpu.c`.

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
- <a name="inv2-assumption-a2"></a>**A2** — Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers.
- <a name="inv2-assumption-a3"></a>**A3** — Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise.
- <a name="inv2-assumption-a4"></a>**A4** — Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links.

| Rule | Type | Check | Verdict | Rule-specific assumptions |
| --- | --- | --- | --- | --- |
| <a name="rule-2-1"></a>2.1 | LockAt | Checks the DSQ lock class at writes of dsq->id. init_dsq() is exempt: it writes a fresh allocation before the queue is published in the hash (2.9). | HOLDS |  |
| <a name="rule-2-2"></a>2.2 | LockAt | Checks the DSQ lock class in dispatch_enqueue() at the dsq_inc_nr() call and at the accesses to the queue's list, rbtree and first_task. On paths with is_local set, checks the runqueue lock class. | HOLDS |  |
| <a name="rule-2-3"></a>2.3 | LockAt | Checks the DSQ lock class at every call of task_unlink_from_dsq(). In dispatch_dequeue(), on paths with is_local set, checks the runqueue lock class. | HOLDS |  |
| <a name="rule-2-4"></a>2.4 | FlagAt | Runs the lockset analysis with two ordering marks in destroy_dsq(): a read of dsq->nr, and a use of &dsq->hash_node, each cleared when the DSQ lock is taken. Checks that both are set at the SCX_DSQ_INVALID write, in every context. | HOLDS |  |
| <a name="rule-2-5"></a>2.5 | Structural | On the control-flow graph of destroy_dsq(), checks that the locked, tested and marked queue is one variable, that every path from taking its lock to the SCX_DSQ_INVALID write takes the nr == 0 edge and the edge where rhashtable_remove_fast() succeeded, and that no function called on the way releases the DSQ lock. | HOLDS |  |
| <a name="rule-2-6"></a>2.6 | Structural | Checks that the only writers of dsq->id are init_dsq() and destroy_dsq(), and that every write in destroy_dsq() assigns SCX_DSQ_INVALID. | HOLDS | [A4](#inv2-assumption-a4) |
| <a name="rule-2-7"></a>2.7 | Structural | On the control-flow graph of dispatch_enqueue(), checks that the SCX_DSQ_INVALID test runs after the queue's lock, that the links and the count use the tested queue, that every path to a link passes the test unless is_local, and that the INVALID edge sets the queue to find_global_dsq() and locks it. Also checks that is_local is exactly dsq->id == SCX_DSQ_LOCAL and never reassigned, and that find_global_dsq() returns a built-in global DSQ. | HOLDS | [A2](#inv2-assumption-a2) |
| <a name="rule-2-8"></a>2.8 | Structural | Finds the calls of list and rbtree insertion primitives that put a task's node into a DSQ: only dispatch_enqueue() and move_local_task_to_local_dsq() (whose queue is a runqueue's local DSQ). Insertions into a list it cannot identify are INCOMPLETE. In each function, every link is followed by dsq_inc_nr() and every dsq_inc_nr() by a link. Checks that dsq->nr only changes by one in dsq_inc_nr()/dsq_dec_nr(), that every dsq_dec_nr() follows an unlink, and that a task is removed after dropped locks only past the nldsq_cursor_lost_task() re-check. | HOLDS | [A1](#inv2-assumption-a1), [A2](#inv2-assumption-a2), [A4](#inv2-assumption-a4) |
| <a name="rule-2-9"></a>2.9 | Structural | Checks that no code takes the address of dsq->id or dsq->nr, writes a DSQ's list or rbtree head directly, or memsets/memcpys a DSQ except init_dsq() (which zeroes it before setting it up), and that scx_bpf_create_dsq() publishes the queue in the hash only after init_dsq(). | HOLDS | [A4](#inv2-assumption-a4) |
| <a name="rule-2-10"></a>2.10 | Structural | Checks that destroy_dsq() marks the queue inside rcu_read_lock() and puts it on the free list on every path, that the IRQ work only hands queues to call_rcu(), that the RCU callback (found from the call_rcu() argument) is never called directly, and that only it (or scx_bpf_create_dsq() before publication) frees a DSQ. | HOLDS | [A3](#inv2-assumption-a3) |
| <a name="rule-2-11"></a>2.11 | Lockdep | Checks the lockdep assertions on the DSQ lock reached from the kfunc against the computed locksets. | HOLDS |  |

**Arm64 VM (2026-12-10).** `p7_inuse` observed refusal of nonempty destruction and `p7_gone` observed a lookup miss after removal.

**x86_64 VM (2026-12-13).** All three cases passed, including `p7_reuse`: the recreated queue went from zero to one task before the move. The scheduler sources match the analyzed ones byte for byte. Test: `tests/runtime/p7_destroy_dsq.c`.

<a name="structural-inv2"></a>
#### Shared Inv2 evidence

| Rule | Status | Location | Evidence |
| --- | --- | --- | --- |
| [2.5](#rule-2-5) | OK | `destroy_dsq ext.c:4667` | every path to the INVALID write takes the branch where rhashtable_remove_fast() removed dsq from the hash: a queue that was not unlinked is never marked (or freed again) |
| [2.5](#rule-2-5) | OK | `destroy_dsq ext.c:4677` | `dsq` is not reassigned between taking dsq->lock and the INVALID write |
| [2.5](#rule-2-5) | OK | `destroy_dsq ext.c:4677` | every path to the INVALID write takes the branch where dsq->nr == 0: a queue that still has tasks is never marked |
| [2.5](#rule-2-5) | OK | `destroy_dsq ext.c:4677` | no function called between taking the lock and writing INVALID releases it |
| [2.6](#rule-2-6) | OK | `destroy_dsq ext.c:4648` | assumption A4 |
| [2.6](#rule-2-6) | OK | `destroy_dsq ext.c:4677` | every write of dsq->id in destroy_dsq is `= SCX_DSQ_INVALID` |
| [2.6](#rule-2-6) | OK | `destroy_dsq ext.c:4677` | write of dsq->id in destroy_dsq |
| [2.6](#rule-2-6) | OK | `init_dsq ext.c:4590` | write of dsq->id in init_dsq |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1518` | assumption A2 |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1518` | assumption A4 |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+2 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1603`, `move_local_task_to_local_dsq ext.c:2264` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK | `dsq_inc_nr ext.c:1367` | assumption A1 |
| [2.8](#rule-2-8) | OK | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK | `move_local_task_to_local_dsq ext.c:2262` | list_add() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK | `move_local_task_to_local_dsq ext.c:2262` | move_local_task_to_local_dsq links and counts only into `dst_dsq`, which is always a runqueue's local DSQ (…->scx.local_dsq) |
| [2.8](#rule-2-8) | OK | `move_local_task_to_local_dsq ext.c:2264` | list_add_tail() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK | `move_local_task_to_local_dsq ext.c:2266` | in move_local_task_to_local_dsq, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK | `move_local_task_to_local_dsq ext.c:2266` | move_local_task_to_local_dsq changes DSQ counts |
| [2.8](#rule-2-8) | OK | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK | `scx_dsq_move ext.c:8423` | in scx_dsq_move, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK | `task_unlink_from_dsq ext.c:1646` | assumption A2 |
| [2.8](#rule-2-8) | OK | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.9](#rule-2-9) | OK | `init_dsq ext.c:4586` | init_dsq zeroes the whole queue (memset 0) before setting it up: nr starts at 0, no links |
| [2.9](#rule-2-9) | OK | `init_dsq ext.c:4586` | memset() over a whole DSQ in init_dsq |
| [2.9](#rule-2-9) | OK | `scx_bpf_create_dsq ext.c:8766` | assumption A4 |
| [2.9](#rule-2-9) | OK | `scx_bpf_create_dsq ext.c:8798` | only scx_bpf_create_dsq (insert) and destroy_dsq (remove) use dsq->hash_node; found: destroy_dsq, scx_bpf_create_dsq |
| [2.9](#rule-2-9) | OK | `scx_bpf_create_dsq ext.c:8798` | scx_bpf_create_dsq: every path to the hash insertion passes init_dsq(): only a zeroed, initialized queue is published |
| [2.10](#rule-2-10) | OK | `destroy_dsq ext.c:4677` | after the INVALID write, every path puts dsq on the free list (llist_add) |
| [2.10](#rule-2-10) | OK | `destroy_dsq ext.c:4677` | destroy_dsq looks up and marks the queue inside rcu_read_lock() |
| [2.10](#rule-2-10) | OK | `free_dsq_irq_workfn ext.c:4637` | a DSQ is freed only by the RCU callback (or by scx_bpf_create_dsq before publication) |
| [2.10](#rule-2-10) | OK | `free_dsq_irq_workfn ext.c:4637` | the IRQ work only hands each queue to an RCU-deferred free (call_rcu / kfree_rcu); calls: call_rcu, llist_del_all |
| [2.10](#rule-2-10) | OK | `free_dsq_irq_workfn ext.c:4637` | the RCU callback (free_dsq_rcufn) is only run by RCU, never called directly |
| [2.10](#rule-2-10) | OK | `process_deferred_reenq_users ext.c:4229` | assumption A3 |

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

**Recorded VM test for [3.4](#rule-3-4) (2026-12-10)** — `p7_select_cpu_affinity` observed 96,691 idle returns from the selectors tested in `ops.select_cpu()`, with zero outside `p->cpus_ptr`. Test: `tests/runtime/p7_select_cpu_affinity.c`.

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
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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

| Rule | Status | Path or context | Evidence |
| --- | --- | --- | --- |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-bpf_iter_scx_dsq_new"></a>
### `bpf_iter_scx_dsq_new`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Evidence |
| --- | --- | --- | --- |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared | [Inv1 structural evidence](#structural-inv1) |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-bpf_iter_scx_dsq_next"></a>
### `bpf_iter_scx_dsq_next`

**Inv1 HOLDS** · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [1.2](#rule-1-2) | OK | rq_locked · held `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read sched_ext_entity.dsq_seq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.2](#rule-1-2) | OK | rq_locked · held `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:646` | read scx_dsq_list_node.priv needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [1.3](#rule-1-3), [1.4](#rule-1-4), [1.5](#rule-1-5), [1.6](#rule-1-6), [1.7](#rule-1-7) | OK | Shared |  | [Inv1 structural evidence](#structural-inv1) |
| [2.11](#rule-2-11) | OK | rq_locked · held `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_create_dsq"></a>
### `scx_bpf_create_dsq`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [2.1](#rule-2-1) | EXEMPT | syscall, unlocked | `init_dsq ext.c:4590` | write scx_dispatch_q.id. fresh allocation, not yet published in the hash (2.9) |
| [2.6](#rule-2-6) | OK |  | `init_dsq ext.c:4590` | write of dsq->id in init_dsq |
| [2.9](#rule-2-9) | OK |  | `init_dsq ext.c:4586` | init_dsq zeroes the whole queue (memset 0) before setting it up: nr starts at 0, no links |
| [2.9](#rule-2-9) | OK |  | `init_dsq ext.c:4586` | memset() over a whole DSQ in init_dsq |
| [2.9](#rule-2-9) | OK |  | `scx_bpf_create_dsq ext.c:8766` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.9](#rule-2-9) | OK |  | `scx_bpf_create_dsq ext.c:8798` | only scx_bpf_create_dsq (insert) and destroy_dsq (remove) use dsq->hash_node; found: destroy_dsq, scx_bpf_create_dsq |
| [2.9](#rule-2-9) | OK |  | `scx_bpf_create_dsq ext.c:8798` | scx_bpf_create_dsq: every path to the hash insertion passes init_dsq(): only a zeroed, initialized queue is published |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_destroy_dsq"></a>
### `scx_bpf_destroy_dsq`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Location | Evidence |
| --- | --- | --- | --- | --- |
| [2.1](#rule-2-1) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · held `rcu`, `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · held `rcu`, `scx_dispatch_q.lock` | `destroy_dsq ext.c:4677` | write scx_dispatch_q.id needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.4](#rule-2-4) | OK | rq_locked · `$mark:dsq_nr_tested=1`, `$mark:dsq_unhashed=1` · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>select_cpu · `$mark:dsq_nr_tested=1`, `$mark:dsq_unhashed=1` · held `rcu`, `scx_dispatch_q.lock`, `task_struct.pi_lock`<br>syscall, tracing, unlocked · `$mark:dsq_nr_tested=1`, `$mark:dsq_unhashed=1` · held `rcu`, `scx_dispatch_q.lock` | `destroy_dsq ext.c:4677` | write scx_dispatch_q.id after a read of dsq->nr and a use of &dsq->hash_node (its removal from the hash)<br>Required `$mark:dsq_nr_tested`, `$mark:dsq_unhashed` |
| [2.5](#rule-2-5) | OK |  | `destroy_dsq ext.c:4667` | every path to the INVALID write takes the branch where rhashtable_remove_fast() removed dsq from the hash: a queue that was not unlinked is never marked (or freed again) |
| [2.5](#rule-2-5) | OK |  | `destroy_dsq ext.c:4677` | `dsq` is not reassigned between taking dsq->lock and the INVALID write |
| [2.5](#rule-2-5) | OK |  | `destroy_dsq ext.c:4677` | every path to the INVALID write takes the branch where dsq->nr == 0: a queue that still has tasks is never marked |
| [2.5](#rule-2-5) | OK |  | `destroy_dsq ext.c:4677` | no function called between taking the lock and writing INVALID releases it |
| [2.6](#rule-2-6) | OK |  | `destroy_dsq ext.c:4648` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.6](#rule-2-6) | OK |  | `destroy_dsq ext.c:4677` | every write of dsq->id in destroy_dsq is `= SCX_DSQ_INVALID` |
| [2.6](#rule-2-6) | OK |  | `destroy_dsq ext.c:4677` | write of dsq->id in destroy_dsq |
| [2.10](#rule-2-10) | OK |  | `destroy_dsq ext.c:4677` | after the INVALID write, every path puts dsq on the free list (llist_add) |
| [2.10](#rule-2-10) | OK |  | `destroy_dsq ext.c:4677` | destroy_dsq looks up and marks the queue inside rcu_read_lock() |
| [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.11](#rule-2-11) | OK | deferred via flush_dispatch_buf · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via flush_dispatch_buf · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via direct_dispatch, do_enqueue_task, flush_dispatch_buf, process_ddsp_deferred_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `move_task_between_dsqs ext.c:2489` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+2 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603`, `move_local_task_to_local_dsq ext.c:2264` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | list_add() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | move_local_task_to_local_dsq links and counts only into `dst_dsq`, which is always a runqueue's local DSQ (…->scx.local_dsq) |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2264` | list_add_tail() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | in move_local_task_to_local_dsq, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | move_local_task_to_local_dsq changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `scx_dsq_move ext.c:8423` | in scx_dsq_move, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `move_local_task_to_local_dsq ext.c:2256` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `move_task_between_dsqs ext.c:2466` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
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
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `consume_dispatch_q ext.c:2542` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `scx_dispatch_q.lock` | `unlink_dsq_and_lock_src_rq ext.c:2415` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+2 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603`, `move_local_task_to_local_dsq ext.c:2264` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | list_add() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | move_local_task_to_local_dsq links and counts only into `dst_dsq`, which is always a runqueue's local DSQ (…->scx.local_dsq) |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2264` | list_add_tail() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | in move_local_task_to_local_dsq, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | move_local_task_to_local_dsq changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `move_local_task_to_local_dsq ext.c:2256` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>rq_locked · held `rcu`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `scx_dispatch_q.lock` | `unlink_dsq_and_lock_src_rq ext.c:2412` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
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
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `consume_dispatch_q ext.c:2542` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `scx_dispatch_q.lock` | `unlink_dsq_and_lock_src_rq ext.c:2415` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+2 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603`, `move_local_task_to_local_dsq ext.c:2264` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | list_add() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | move_local_task_to_local_dsq links and counts only into `dst_dsq`, which is always a runqueue's local DSQ (…->scx.local_dsq) |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2264` | list_add_tail() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | in move_local_task_to_local_dsq, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | move_local_task_to_local_dsq changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `move_local_task_to_local_dsq ext.c:2256` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>rq_locked · held `rcu`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `scx_dispatch_q.lock` | `unlink_dsq_and_lock_src_rq ext.c:2412` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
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
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `move_task_between_dsqs ext.c:2489` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+2 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603`, `move_local_task_to_local_dsq ext.c:2264` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | list_add() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | move_local_task_to_local_dsq links and counts only into `dst_dsq`, which is always a runqueue's local DSQ (…->scx.local_dsq) |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2264` | list_add_tail() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | in move_local_task_to_local_dsq, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | move_local_task_to_local_dsq changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `scx_dsq_move ext.c:8423` | in scx_dsq_move, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `move_local_task_to_local_dsq ext.c:2256` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `move_task_between_dsqs ext.c:2466` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked, syscall, unlocked, deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked, syscall, unlocked · held `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked, syscall, unlocked · held `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_nr_queued"></a>
### `scx_bpf_dsq_nr_queued`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Evidence |
| --- | --- | --- | --- |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared | [Inv2 structural evidence](#structural-inv2) |

[Back to results](#1-results)

<a name="evidence-scx_bpf_dsq_peek"></a>
### `scx_bpf_dsq_peek`

Inv1 N/A · **Inv2 HOLDS** · Inv3 N/A

| Rule | Status | Path or context | Evidence |
| --- | --- | --- | --- |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.7](#rule-2-7), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_ddsp_deferred_locals, process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |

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
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1562`, `dispatch_enqueue ext.c:1568` (+1 equivalent sites) | addr scx_dispatch_q.priq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1582`, `dispatch_enqueue ext.c:1593` (+1 equivalent sites) | addr scx_dispatch_q.list needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | addr scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1584`, `dispatch_enqueue ext.c:1596` (+1 equivalent sites) | write scx_dispatch_q.first_task needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.2](#rule-2-2) | OK | rq_locked · `is_local=1` · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · `is_local=1` · held `rq.__lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.2](#rule-2-2) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_enqueue ext.c:1613` | call dsq_inc_nr needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `consume_dispatch_q ext.c:2542` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · `is_local=1` · held `rq.__lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs rq.__lock (is_local: local DSQ, protected by its rq lock)<br>Required `rq.__lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_locals · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue ext.c:1704` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1731` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.3](#rule-2-3) | OK | rq_locked · held `rcu`, `scx_dispatch_q.lock` | `unlink_dsq_and_lock_src_rq ext.c:2415` | call task_unlink_from_dsq needs scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1518` | is_local is exactly `dsq->id == SCX_DSQ_LOCAL` and never changed: an INVALID queue never skips the lock and the test |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | `dsq` is not reassigned otherwise between the test and the links |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every link and count of the task in dispatch_enqueue is on the tested queue `dsq` |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | every path that links the task passes the SCX_DSQ_INVALID test, unless the queue is runqueue-local (is_local) |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1532` | the SCX_DSQ_INVALID test of dsq runs with dsq->lock already taken |
| [2.7](#rule-2-7) | OK |  | `dispatch_enqueue ext.c:1536` | after the test finds SCX_DSQ_INVALID, every path to a link sets dsq = find_global_dsq() and locks it |
| [2.7](#rule-2-7) | OK |  | `find_global_dsq ext.c:330` | find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1518` | assumption A4. Effects outside the typed scheduler model, such as writes through untyped pointers or assembly, do not bypass the checked writes or corrupt the relevant fields or links. |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | every path after rb_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1568` | rb_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+2 equivalent sites) | every path after list_add() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1579`, `dispatch_enqueue ext.c:1582` (+1 equivalent sites) | list_add() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603`, `move_local_task_to_local_dsq ext.c:2264` | every path after list_add_tail() calls dsq_inc_nr() |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1603` | list_add_tail() links a real task into a DSQ in dispatch_enqueue |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | dispatch_enqueue changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `dispatch_enqueue ext.c:1613` | in dispatch_enqueue, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1405` | dsq_dec_nr only writes dsq->nr - 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_dec_nr ext.c:1408` | write of dsq->nr in dsq_dec_nr |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | assumption A1. Each custom DSQ has fewer than 2^32 simultaneously linked real tasks. |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1367` | dsq_inc_nr only writes dsq->nr + 1 |
| [2.8](#rule-2-8) | OK |  | `dsq_inc_nr ext.c:1370` | write of dsq->nr in dsq_inc_nr |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | list_add() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2262` | move_local_task_to_local_dsq links and counts only into `dst_dsq`, which is always a runqueue's local DSQ (…->scx.local_dsq) |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2264` | list_add_tail() links a real task into a DSQ in move_local_task_to_local_dsq |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | in move_local_task_to_local_dsq, every path to dsq_inc_nr() first links the task |
| [2.8](#rule-2-8) | OK |  | `move_local_task_to_local_dsq ext.c:2266` | move_local_task_to_local_dsq changes DSQ counts |
| [2.8](#rule-2-8) | OK |  | `reenq_user ext.c:4199` | in reenq_user, every path to the removal of the task, after a lock was dropped, re-checks with nldsq_cursor_lost_task() that it is still in the queue |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1646` | assumption A2. Insertion receives a detached task. Removal receives a task linked into the same locked allocation. The task-rq ownership protocol preserves those preconditions through transfers. |
| [2.8](#rule-2-8) | OK |  | `task_unlink_from_dsq ext.c:1658` | in task_unlink_from_dsq, every path to dsq_dec_nr() first unlinks the task |
| [2.10](#rule-2-10) | OK |  | `process_deferred_reenq_users ext.c:4229` | assumption A3. Each pointer kept across invalidation refers to the same live allocation through its last use. Deferred re-enqueue still has an open obligation to establish this premise. |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `dispatch_dequeue_locked ext.c:1729` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `move_local_task_to_local_dsq ext.c:2256` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock` | `nldsq_cursor_lost_task ext.c:678` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | deferred via process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_cursor_next_task ext.c:635` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock. dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ (`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the `enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN \| 2 (include/linux/sched/ext.h:59). So on every feasible path to this call, dsq->lock is held. Proving this automatically would need value analysis of dsq->id and enq_flags.<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock`<br>rq_locked · held `rcu`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_locals, process_deferred_reenq_users · held `rq.__lock`, `scx_dispatch_q.lock`<br>deferred via process_deferred_reenq_users · held `scx_dispatch_q.lock` | `nldsq_next_task ext.c:588` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.11](#rule-2-11) | OK | rq_locked · held `rcu`, `scx_dispatch_q.lock` | `unlink_dsq_and_lock_src_rq ext.c:2412` | lockdep requires scx_dispatch_q.lock<br>Required `scx_dispatch_q.lock` |
| [2.5](#rule-2-5), [2.6](#rule-2-6), [2.8](#rule-2-8), [2.9](#rule-2-9), [2.10](#rule-2-10) | OK | Shared |  | [Inv2 structural evidence](#structural-inv2) |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock` | `move_remote_task_to_local_dsq ext.c:2302` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |
| [3.1](#rule-3-1) | OK | rq_locked · held `rcu`, `rq.__lock`<br>rq_locked · held `rcu`, `rq.__lock`, `scx_dispatch_q.lock` | `task_allowed_on_cpu sched.h:2823` | read task_struct.cpus_ptr needs task_struct.pi_lock or rq.__lock<br>Required `task_struct.pi_lock` or `rq.__lock` |

[Back to results](#1-results)
