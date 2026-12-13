/*
 * A small C file with the kernel patterns that facts.py has to understand.
 *
 * Each pattern is written the way it looks after the kernel macros are expanded, because that is what the .i files contain. The comment above each
 * function says which kernel macro it copies. tests/test_facts.py checks the exact facts we get for every function.
 */

typedef struct raw_spinlock { int dep_map; } raw_spinlock_t;
typedef unsigned int u32;

struct dsq {
	raw_spinlock_t lock;
	u32 seq;
	u32 nr;
	struct dsq *next;
	u32 arr[4];
};

struct entity { u32 dsq_seq; struct dsq *dsq; };
struct task { struct entity scx; raw_spinlock_t pi_lock; };

static raw_spinlock_t global_lock;

void _raw_spin_lock(raw_spinlock_t *l);
void _raw_spin_unlock(raw_spinlock_t *l);
unsigned long _raw_spin_lock_irqsave(raw_spinlock_t *l);
void _raw_spin_unlock_irqrestore(raw_spinlock_t *l, unsigned long f);
int lock_is_held(int *dep_map);
void rcu_read_lock(void);
void rcu_read_unlock(void);
void list_add(void *node, void *head);

/* plain read and write */
void plain(struct dsq *d, struct task *p)
{
	d->nr = 1;
	p->scx.dsq_seq = d->seq;
}

/* WRITE_ONCE(d->seq, d->seq + 1), including the sizeof() type check */
void write_once(struct dsq *d)
{
	(void)sizeof(char[1 - 2 * !(sizeof(d->seq) == 4)]);
	*(volatile typeof(d->seq) *)&(d->seq) = (d->seq + 1);
}

/* READ_ONCE(d->nr) */
u32 read_once(struct dsq *d)
{
	return (*(const volatile typeof(d->nr) *)&(d->nr));
}

/* ++, compound assignment, array element */
void modify(struct dsq *d)
{
	d->nr++;
	d->seq += 2;
	d->arr[1] = 3;
}

/* &field escapes into a call (list_add(&p->node, &dsq->list)) */
void escape(struct dsq *d, struct task *p)
{
	list_add(&p->scx, &d->next);
}

/* raw_spin_lock(&d->lock) ... raw_spin_unlock(&d->lock) */
void locked(struct dsq *d)
{
	_raw_spin_lock(&d->lock);
	d->seq = 0;
	_raw_spin_unlock(&d->lock);
}

/* lockdep_assert_held(&p->pi_lock) */
void asserted(struct task *p)
{
	do { (void)(!(lock_is_held(&(&p->pi_lock)->dep_map) != 0)); } while (0);
}

/* lockdep_assert_held(&p->pi_lock) as it expands in Linux v7.1: the check above,
 * then (void)(&l), a lock-context annotation that compiles to nothing */
void asserted_v71(struct task *p)
{
	do {
		do { (void)(!(lock_is_held(&(&p->pi_lock)->dep_map) != 0)); } while (0);
		do { (void)(&p->pi_lock); } while (0);
	} while (0);
}

/* rcu_read_lock(); lock through a local pointer and a global */
void indirect_lock(struct dsq *d)
{
	raw_spinlock_t *l = &d->lock;

	rcu_read_lock();
	_raw_spin_lock(l);
	_raw_spin_unlock(l);
	_raw_spin_lock(&global_lock);
	_raw_spin_unlock(&global_lock);
	rcu_read_unlock();
}

/* the lock comes from a helper, like __rq_lockp(rq) */
static raw_spinlock_t *lockp(struct dsq *d) { return &d->lock; }

void helper_lock(struct dsq *d)
{
	_raw_spin_lock(lockp(d));
}

/* guard(raw_spinlock)(&d->lock) */
typedef struct { raw_spinlock_t *lock; } class_raw_spinlock_t;
static inline class_raw_spinlock_t class_raw_spinlock_constructor(raw_spinlock_t *l)
{
	class_raw_spinlock_t t = { .lock = l };
	_raw_spin_lock(t.lock);
	return t;
}
static inline void class_raw_spinlock_destructor(class_raw_spinlock_t *t) { _raw_spin_unlock(t->lock); }
static inline void __class_raw_spinlock_cleanup_ctx(class_raw_spinlock_t **t) { }

void guarded(struct dsq *d)
{
	{
		class_raw_spinlock_t g __attribute__((__cleanup__(class_raw_spinlock_destructor))) =
			class_raw_spinlock_constructor(&d->lock),
			*u __attribute__((__cleanup__(__class_raw_spinlock_cleanup_ctx))) = (void *)&d->lock;
		d->seq = 7;
	}
	d->nr = 0;
}

/* function pointer call, like sch->ops.enqueue(p) */
struct ops { void (*enqueue)(struct task *p); };
void icall(struct ops *o, struct task *p)
{
	o->enqueue(p);
}