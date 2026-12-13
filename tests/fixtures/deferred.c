# 1 "kernel/sched/deferred_idioms.c"
/*
 * A kfunc that only records a request, and a consumer that performs it later,
 * as scx_bpf_dsq_insert() / flush_dispatch_buf() do. Used by
 * tests/test_deferred.py.
 */

typedef struct raw_spinlock { int dep_map; } raw_spinlock_t;
typedef unsigned int u32;

struct rq { raw_spinlock_t __lock; };
struct dsq { raw_spinlock_t lock; u32 nr; };
struct buf { u32 slot; u32 cursor; };
struct sched { int aborting; };

void _raw_spin_lock(raw_spinlock_t *l);
void _raw_spin_unlock(raw_spinlock_t *l);
int lock_is_held(int *dep_map);

/* the error machinery: writes here are "abort", not a request */
static void scx_exit(struct sched *s) { s->aborting = 1; }

/* the kfunc: record the request, or abort */
void kf_insert(struct buf *b, struct sched *s, u32 v)
{
	if (v > 100) {
		scx_exit(s);
		return;
	}
	b->slot = v;
	b->cursor++;
}

/* the actual effect */
static void enqueue(struct dsq *d, struct rq *rq)
{
	do { int w = !lock_is_held(&(&rq->__lock)->dep_map); (void)w; } while (0);
	_raw_spin_lock(&d->lock);
	d->nr++;
	_raw_spin_unlock(&d->lock);
}

/* the consumer: called later by the kernel, with the rq lock held */
void consume(struct buf *b, struct dsq *d, struct rq *rq)
{
	if (b->cursor) {
		(void)b->slot;
		enqueue(d, rq);
	}
	b->cursor = 0;
}

/* reads the error field only */
void check_abort(struct sched *s, struct dsq *d, struct rq *rq)
{
	if (s->aborting)
		return;
	enqueue(d, rq);
}

/* how the kernel calls the consumer */
void kernel_entry(struct buf *b, struct dsq *d, struct rq *rq)
{
	_raw_spin_lock(&rq->__lock);
	consume(b, d, rq);
	_raw_spin_unlock(&rq->__lock);
}

void consume_either_lock(struct dsq *d, struct rq *rq)
{
	do {
		int w = !(lock_is_held(&(&rq->__lock)->dep_map) ||
			  lock_is_held(&(&d->lock)->dep_map));
		(void)w;
	} while (0);
	d->nr++;
}

void consume_two_lock_choices(struct dsq *d, struct rq *rq)
{
	int one = !(lock_is_held(&(&rq->__lock)->dep_map) || lock_is_held(&(&d->lock)->dep_map)); int two = !(lock_is_held(&(&rq->__lock)->dep_map) || lock_is_held(&(&d->lock)->dep_map));
	(void)one;
	(void)two;
}

void consume_bad_unlock(struct dsq *d)
{
	_raw_spin_unlock(&d->lock);
}

struct recursive_buf { u32 cursor; };

void consume_recursive(struct recursive_buf *b)
{
	if (b->cursor)
		consume_recursive(b);
}

struct route_buf { u32 slot; u32 cursor; };

void route_request(struct route_buf *b)
{
	b->slot = 1;
	b->cursor++;
}

void route_split_request(struct route_buf *b, int which)
{
	if (which)
		b->slot = 1;
	else
		b->cursor++;
}

void route_partial_request(struct route_buf *b, int which)
{
	if (which)
		b->slot = 1;
	b->cursor++;
}

void route_uncommitted_slot(struct route_buf *b, int which)
{
	b->slot = 1;
	if (which)
		b->cursor++;
}

void route_consumer(struct route_buf *b, struct dsq *d, struct rq *rq)
{
	if (b->cursor) {
		(void)b->slot;
		enqueue(d, rq);
	}
}

void route_split_consumer(struct route_buf *b, struct dsq *d, struct rq *rq)
{
	if (b->cursor)
		(void)b->slot;
	else
		enqueue(d, rq);
}

void route_missing_read(struct route_buf *b, struct dsq *d, struct rq *rq)
{
	if (b->cursor)
		enqueue(d, rq);
}

void route_partial_consumer(struct route_buf *b, struct dsq *d, struct rq *rq, int which)
{
	if (b->cursor) {
		if (which)
			(void)b->slot;
		enqueue(d, rq);
	}
}

struct route_node { int present; };
struct route_pending { struct route_node head; };
struct route_item { u32 value; struct route_node node; };

void list_add_tail(struct route_node *, struct route_node *);
void list_del_init(struct route_node *);
int route_list_empty(struct route_node *);
static void route_activate(struct route_pending *pending) { (void)pending; }

void route_register(struct route_pending *pending, struct route_item *item)
{
	item->value = 1;
	list_add_tail(&item->node, &pending->head);
	route_activate(pending);
}

void route_unregistered(struct route_pending *pending, struct route_item *item)
{
	item->value = 1;
	route_activate(pending);
}

void route_pop(struct route_pending *pending, struct route_item *item, struct dsq *d, struct rq *rq)
{
	if (!route_list_empty(&pending->head)) {
		(void)item->value;
		list_del_init(&item->node);
		enqueue(d, rq);
	}
}

void route_pop_missing(struct route_pending *pending, struct route_item *item, struct dsq *d, struct rq *rq)
{
	if (!route_list_empty(&pending->head)) {
		(void)item->value;
		enqueue(d, rq);
	}
}
