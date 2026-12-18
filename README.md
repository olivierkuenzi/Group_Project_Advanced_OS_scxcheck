# scxcheck

Static checker for scheduling invariants of the Linux `sched_ext` kfuncs (Linux v7.1).

CS-477 Advanced Operating Systems (EPFL, fall 2026), Project 7: *Extracting kernel scheduling constraints from sched_ext kfuncs*.

## The project

With `sched_ext`, a scheduling policy is written as a BPF program and loaded at runtime. The program changes the scheduler state through **kfuncs**, kernel functions that BPF may call. The BPF verifier checks the BPF program, but not the kernel code behind the kfuncs. That code relies on rules such as "this lock must be held here", which are mostly written only in comments and `lockdep` assertions.

We found three such rules (invariants) by reading the code by hand. We then built **scxcheck**, a static tool that checks them on all 59 `sched_ext` kfuncs, and wrote runtime tests for what static analysis cannot decide.

## The three invariants

| | Invariant | Meaning |
|---|---|---|
| **Inv1** | DSQ iterator snapshot | A walk over a user DSQ (`bpf_for_each(scx_dsq, ...)`) returns each task at most once, and only tasks enqueued before the walk started, even if other CPUs modify the DSQ meanwhile. Enforced by a sequence counter, a per-task stamp and a per-iterator snapshot, all under the DSQ lock. |
| **Inv2** | Destroyed DSQs stay empty | Once a custom DSQ is removed and marked `SCX_DSQ_INVALID`, it stays empty until it is freed after the RCU grace period, even if another CPU still holds a pointer to it. |
| **Inv3** | `pi_lock` and affinity in CPU selection | The default CPU selection runs with the task's `pi_lock` (or rq lock) held, and a returned idle CPU is in the task's affinity mask. |

The formal statements are in [`docs/report.md`](docs/report.md).

## Results

| Invariant | HOLDS | VIOLATED | N/A |
|---|---|---|---|
| Inv1 | 15 | 0 | 44 |
| Inv2 | 20 | 0 | 39 |
| Inv3 | 7 | 1 | 51 |

Three Inv3 kfuncs (the CPU-selection ones) also need a runtime test for the returned CPU. No verdict is INCOMPLETE.

The Inv3 violation is a real bug: the COMPAT `scx_bpf_select_cpu_and` calls `scx_task_sched(p)` on an error path without holding `p->pi_lock` or the rq lock. Our runtime test triggers a lockdep warning, and it can dereference NULL if `p` has exited. It was fixed upstream by commit [`0a85182723b6`](https://git.kernel.org/torvalds/c/0a85182723b65ad8bee8131bc38fcf0347d6679b) (CVE-2026-98220).

The full per-kfunc report with evidence is [`docs/report.md`](docs/report.md).

## How the tool works

scxcheck is a pipeline of four parts:

1. **Frontend**: parses the preprocessed kernel files (`kernel/preprocessed/*.i`) with libclang, lists the kfuncs and their contexts, extracts the *facts* of each function (lock calls, field reads and writes, calls) and builds the call graph from each kfunc.
2. **Analysis**: builds a control-flow graph per function and runs an interprocedural lockset dataflow, so every fact knows which locks may be held on each path. It also follows *deferred* effects, work that a kfunc requests and the kernel runs later.
3. **Checking**: each invariant is a set of rules (lock held at an access, flag set before an access, lockdep assertion holds, code structure, runtime-only). The checker gives each kfunc one verdict per invariant: HOLDS, VIOLATED, N/A or INCOMPLETE.
4. **Validation**: a self-check compares our locksets with all lockdep assertions in the kernel code, mutation tests check that the rules catch broken code, and runtime BPF tests run in a VM with lockdep enabled.

## Repository layout

```
scxcheck/              the tool
  frontend.py, inventory.py, kconfig.py, facts.py, callgraph.py, contexts.py   frontend
  cfg.py, dataflow.py, deferred.py                                             analysis
  invariants/          the three invariants, the checker engine and the report
  justifications.py    the few manually justified exceptions
kernel/preprocessed/   preprocessed Linux v7.1 sources (.i) and the kernel config
kernel/src/            original sched_ext sources (for the kfunc lists and line numbers)
tests/                 unit tests and mutation tests (pytest)
tests/runtime/         runtime BPF tests and their logs
docs/report.md         generated report
```

## Usage

Requires Python 3.10+. The `libclang` package from pip includes the Clang library, so nothing else is needed.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
```

Check the invariants and write the report:

```bash
python -m scxcheck check            # verdicts for all kfuncs and invariants
python -m scxcheck check -v scx_bpf_dsq_move --inv inv1   # explain one kfunc
python -m scxcheck report           # writes docs/report.md
```

Other commands, for exploring the kernel code:

```bash
python -m scxcheck inventory                # all kfuncs, their flags and callers
python -m scxcheck callgraph scx_bpf_dsq_move
python -m scxcheck locks scx_bpf_dsq_move   # locks held at each fact
python -m scxcheck selfcheck                # our locksets vs. the kernel's lockdep assertions
```

Run the tests:

```bash
pytest
```

The runtime tests in `tests/runtime/` are `sched_ext` selftests. They need a Linux v7.1 VM with `sched_ext` and lockdep enabled: copy them into `tools/testing/selftests/sched_ext/`, build them and run `run.sh` as root. The logs of our run are in `tests/runtime/results/`.

## Team

Olivier Küenzi, Luka Djordjevic, Siméon Béguin, Pınar Oray
