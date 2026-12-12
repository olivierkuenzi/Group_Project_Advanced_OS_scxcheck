# 1 "kernel/sched/dataflow_idioms.c"
/*
 * Small C file with the control-flow and locking patterns the lockset
 * dataflow must handle, written as they look after macro expansion.
 *
 * The line marker above makes the tool see this file as scheduler code
 * (kernel/sched/...), so that calls between these functions are followed,
 * exactly as for the real kernel.
 *
 * Every function is used by tests/test_dataflow.py.
 */

typedef struct raw_spinlock { int dep_map; } raw_spinlock_t;
typedef unsigned int u32;
typedef _Bool bool;

struct dsq { raw_spinlock_t lock; u32 nr; u32 seq; };
struct scx_rq { bool in_select_cpu; u32 flags; };
struct rq { raw_spinlock_t __lock; struct scx_rq scx; u32 val; };
struct task { raw_spinlock_t pi_lock; u32 cpu; };

enum { SCX_RQ_IN_BALANCE = 1 };

void _raw_spin_lock(raw_spinlock_t *l);
void _raw_spin_unlock(raw_spinlock_t *l);
int _raw_spin_trylock(raw_spinlock_t *l);
int lock_is_held(int *dep_map);
struct rq *scx_locked_rq(void);
struct rq *this_rq(void);

/* if (x) lock ... if (x) unlock: the two tests must be correlated */
void branch_lock(struct dsq *d, int x)
{
	bool need = x > 3;

	if (need)
		_raw_spin_lock(&d->lock);
	d->nr = 1;
	if (need)
		_raw_spin_unlock(&d->lock);
}

/* trylock in a condition: the lock is held only on the true branch */
void trylock_cond(struct dsq *d)
{
	if (_raw_spin_trylock(&d->lock)) {
		d->nr = 1;
		_raw_spin_unlock(&d->lock);
	}
	d->seq = 2;
}

/* trylock stored in a local and returned, as raw_spin_rq_trylock() does */
static bool try_helper(struct dsq *d)
{
	bool ret;

	ret = _raw_spin_trylock(&d->lock);
	if (!ret || d->seq == 0)
		return ret;
	_raw_spin_unlock(&d->lock);
	return 0;
}

void trylock_ret(struct dsq *d)
{
	if (!try_helper(d))
		return;
	d->nr = 1;
	_raw_spin_unlock(&d->lock);
}

/* lock; if (err) goto out; ...; out: unlock */
void goto_out(struct dsq *d, int err)
{
	_raw_spin_lock(&d->lock);
	if (err)
		goto out;
	d->nr = 1;
out:
	_raw_spin_unlock(&d->lock);
	d->seq = 3;
}

/* loop with break while holding the lock */
void loop_break(struct dsq *d, int n)
{
	for (;;) {
		_raw_spin_lock(&d->lock);
		if (d->nr > n)
			break;
		_raw_spin_unlock(&d->lock);
	}
	d->seq = 4;
	_raw_spin_unlock(&d->lock);
}

/* do { } while (0) must not create a loop */
void do_while_zero(struct dsq *d)
{
	do {
		_raw_spin_lock(&d->lock);
	} while (0);
	d->nr = 5;
	_raw_spin_unlock(&d->lock);
}

/* lockdep_assert(lockdep_is_held(a) || lockdep_is_held(b)) */
void or_assert(struct dsq *a, struct task *p)
{
	do {
		int __ret_warn_on = !(lock_is_held(&(&a->lock)->dep_map) || lock_is_held(&(&p->pi_lock)->dep_map));
		(void)__ret_warn_on;
	} while (0);
}

void or_assert_caller(struct dsq *a, struct task *p)
{
	_raw_spin_lock(&p->pi_lock);
	or_assert(a, p);
	_raw_spin_unlock(&p->pi_lock);
}

/* lock taken only if the caller does not already hold an rq lock (cpuperf_set) */
void ctx_pred(struct rq *rq)
{
	struct rq *locked_rq = scx_locked_rq();

	if (!locked_rq)
		_raw_spin_lock(&rq->__lock);
	rq->val = 1;
	if (!locked_rq)
		_raw_spin_unlock(&rq->__lock);
}

/* in_select_cpu decides which lock protects the task (select_cpu_from_kfunc) */
void select_cpu_like(struct task *p)
{
	if (this_rq()->scx.in_select_cpu) {
		p->cpu = 1;
	} else if (!scx_locked_rq()) {
		_raw_spin_lock(&p->pi_lock);
		p->cpu = 2;
		_raw_spin_unlock(&p->pi_lock);
	}
}

/* rq == scx_locked_rq() passed as a parameter (schedule_dsq_reenq) */
static void eq_callee(struct rq *rq, struct rq *locked_rq)
{
	if (rq == locked_rq)
		rq->val = 7;
}

void eq_caller(void)
{
	eq_callee(this_rq(), scx_locked_rq());
}

/* this_rq()->scx.flags & SCX_RQ_IN_BALANCE implies the rq lock (scx_dsq_move) */
void in_balance_like(struct rq *src)
{
	bool in_balance = this_rq()->scx.flags & SCX_RQ_IN_BALANCE;

	if (in_balance)
		_raw_spin_unlock(&this_rq()->__lock);
	_raw_spin_lock(&src->__lock);
	src->val = 8;
	_raw_spin_unlock(&src->__lock);
	if (in_balance)
		_raw_spin_lock(&this_rq()->__lock);
}

/* a helper that takes the lock it is given (lock class passed by parameter) */
static void lock_it(raw_spinlock_t *l) { _raw_spin_lock(l); }

void param_lock(struct dsq *d)
{
	lock_it(&d->lock);
	d->nr = 9;
	_raw_spin_unlock(&d->lock);
}

/* switch with fallthrough and default */
void switch_lock(struct dsq *d, int k)
{
	switch (k) {
	case 0:
		_raw_spin_lock(&d->lock);
		/* fallthrough */
	case 1:
		d->nr = 10;
		break;
	default:
		return;
	}
}
