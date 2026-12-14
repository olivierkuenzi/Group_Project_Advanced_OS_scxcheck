"""Report regressions for evidence grouping, navigation, and verdict accounting."""

import re
from dataclasses import replace

from scxcheck import cli
from scxcheck.deferred import DeferredEdge
from scxcheck.invariants import all_invariants
from scxcheck.invariants.base import Check, FlagAt, FormalStatement, Invariant, LockAt, Rule, Runtime, Structural, Verdict
from scxcheck.invariants.report import BUNDLED_COMMIT, J31_REASON, Build, explain, group, markdown


def observation(rule="1.1", **changes):
    row = Check(
        rule, "OK", "check ext.c:30", "stamp requires a lock class",
        ctx="rq_locked", held=("rq.__lock",), via=("root", "check"), origin_kind="direct",
        requirements=("rq.__lock",), site=("check", 0), witness_kind="representative",
    )
    return replace(row, **changes)


def verdict(name, invariant, status="HOLDS", checks=(), runtime=(), edges=()):
    return Verdict(name, invariant, status, [], list(checks), list(runtime), tuple(edges))


def test_equivalent_site_compaction_keeps_variants_and_all_failures():
    local = observation(flags=(("is_local", 1),))
    local_site = replace(local, where="check ext.c:31", site=("check", 1))
    local_third_site = replace(local, where="check ext.c:32", site=("check", 2))
    nonlocal_ = replace(
        local, what="stamp requires the DSQ lock", held=("scx_dispatch_q.lock",),
        requirements=("scx_dispatch_q.lock",), flags=(("is_local", 0),),
    )
    failed = replace(local, status="FAIL", ctx="syscall", held=(), what="missing runqueue lock")
    second_fail = replace(failed, where="check ext.c:33", site=("check", 3))
    different_observation = replace(local, flags=(("is_local", 1), ("condition", 1)))
    v = verdict("root", "inv1", "VIOLATED", (
        local, local_site, local_third_site, nonlocal_, failed, second_fail, different_observation,
    ))
    assert sorted(len(rows) for rows in group(v.checks)) == [1, 1, 1, 1, 3]
    compact = "\n".join(explain(v))
    full = "\n".join(explain(v, full=True))
    assert "check ext.c:30, check ext.c:31 (+1 equivalent sites)" in compact
    assert "check ext.c:32" not in compact
    assert "check ext.c:32" in full
    assert "Observation flags: is_local=1, condition=1." in full
    assert "Observation flags" not in compact
    assert compact.count("1.1 OK") == 3
    assert full.count("1.1 OK") == 5
    assert compact.count("1.1 FAIL") == full.count("1.1 FAIL") == 2


def test_same_site_keeps_context_lock_requirement_and_witness_paired():
    rq = observation(
        "3.2", ctx="rq_locked", held=("rcu", "rq.__lock"), requirements=("rq-equality",),
        via=("selector", "rq_case"), what="matching runqueue",
    )
    pi = replace(
        rq, ctx="select_cpu", held=("rcu", "task_struct.pi_lock"), requirements=("task-ok",),
        via=("selector", "pi_case"), what="matching task argument",
    )
    lines = explain(verdict("selector", "inv3", checks=(pi, rq)))
    assert len(lines) == 2
    assert "matching runqueue" in lines[0] and "rq_locked" in lines[0] and "rq.__lock" in lines[0]
    assert "rq_case" in lines[0] and "task_struct.pi_lock" not in lines[0] and "pi_case" not in lines[0]
    assert "matching task argument" in lines[1] and "select_cpu" in lines[1] and "pi_case" in lines[1]
    assert "task_struct.pi_lock" in lines[1] and "rq.__lock" not in lines[1]


def test_linked_report_matrix_shared_reasons_and_structural_only():
    runtime = Runtime("3.4", "Measure idle outcomes", test="affinity")
    ex = Check("2.1", "EXEMPT", "init ext.c:10", "new allocation", origin_kind="direct")
    structural = Check("2.2", "OK", "init ext.c:11", "initialized", origin_kind="structural")
    invs = [
        Invariant("inv1", "Iterator", "", frozenset(), [Rule("1.1", "Rule with A | B\nA literal \\| C")],
                  formal=FormalStatement("Snapshot", r"\forall p", "Notation", "Scope")),
        Invariant("inv2", "Destruction", "", frozenset(),
                  [Rule("2.1", "Rule"), Structural("2.2", "Structural"), Rule("2.3", "Ordering")]),
        Invariant("inv3", "Affinity", "", frozenset(), [Rule("3.3", "Check a lock"), runtime]),
    ]
    names = ["z_insert", "a_insert", "create", "selector", *[f"unused_{i:02}" for i in range(55)]]
    verdicts = {(name, inv.id): verdict(name, inv.id, "N/A") for name in names for inv in invs}
    verdicts["create", "inv2"] = verdict("create", "inv2", checks=(ex, structural))
    fallback = observation(
        "2.3", status="OK", reason_id="global-dsq-fallback",
        justification="The target switches to a built-in DSQ.",
        origin_kind="deferred", consumer="dequeue", ctx="via:dequeue",
        entry_locks=("rq.__lock",), via=("dequeue", "check"),
    )
    local = replace(
        fallback, reason_id="local-dsq", justification="A foreign lock covers a different queue.",
    )
    normal = replace(fallback, status="OK", reason_id="", justification="", what="ordering evidence")
    for name in ("z_insert", "a_insert"):
        edges = (DeferredEdge(name, "request", [], "dequeue", []), DeferredEdge(name, "other", [], "followed_only", []))
        verdicts[name, "inv2"] = verdict(
            name, "inv2", checks=(normal, fallback, local, structural), edges=edges,
        )
    fail = observation("3.3", status="FAIL", ctx="syscall", held=("rcu",), requirements=("rq.__lock", "task_struct.pi_lock"))
    verdicts["selector", "inv3"] = verdict("selector", "inv3", "VIOLATED", checks=(fail,), runtime=(runtime,))
    verdicts["a_insert", "inv3"] = verdict("a_insert", "inv3", checks=(replace(fail, status="OK"),), runtime=(runtime,))

    report = markdown(invs, verdicts, Build(4096))
    results = report.split("## 1. Results\n")[1].split("### Summary\n")[0]
    lines = [line for line in results.splitlines() if line.startswith("| `")]
    assert len(lines) == 59
    assert sum(line.count("|") - 2 for line in lines) == 177
    assert lines[0].startswith("| `a_insert`")
    assert "[**VIOLATED + RUNTIME**](#evidence-selector)" in report
    assert "| Inv3 | 1 | 1 | 57 | 2 |" in report
    assert "| Inv2 | 3 | 0 | 56 | 0 |" in report
    assert "JUSTIFIED" not in report
    assert "## 2. Findings" in report and "**1 violation · 2 verified routes**" in report
    assert report.count("## R1 — Global DSQ fallback") == 1
    assert report.count("[R1 · Global DSQ fallback](#finding-r1)") == 2
    assert "structural checks only" not in report and "EXEMPT" in report
    assert "[Inv2 structural evidence](#structural-inv2)" in report
    assert "### `unused_00`" not in report
    assert "`followed_only`" in report
    assert r"Rule with A \| B<br>A literal \| C" in report
    assert r"\forall p" in report and report.index("## Formal invariants") < report.index("## 1. Results")
    anchors = re.findall(r'<a name="([^"]+)">', report)
    assert len(anchors) == len(set(anchors))
    assert set(re.findall(r"\]\(#([^)]+)\)", report)) <= set(anchors)


def test_verified_fallback_keeps_its_link():
    inv = Invariant("inv2", "Destruction", "", frozenset(), [Rule("2.3", "Check fallback")])
    checked_route = observation("2.3", reason_id="global-dsq-fallback", what="Checks the replacement DSQ")
    report = markdown([inv], {("insert", "inv2"): verdict("insert", "inv2", checks=(checked_route,))}, Build(4096))
    assert "**0 violations · 1 verified route**" in report
    assert "[R1 · Global DSQ fallback](#finding-r1)" in report
    assert "[HOLDS](#evidence-insert)" in report
    assert "Manual reasoning" not in report


def test_shared_unresolved_obligation_appears_once():
    inv = Invariant("inv2", "Destruction", "", frozenset(), [Rule("2.9", "Check deferred membership")])
    pending = observation("2.9", status="INCOMPLETE", origin_kind="structural",
                          reason_id="missing-dequeue-evidence", what="Missing deferred dequeue evidence")
    results = {(name, "inv2"): verdict(name, "inv2", "INCOMPLETE", checks=(pending,))
               for name in ("destroy", "reenqueue")}
    report = markdown([inv], results, Build(4096))
    assert report.count("### U1 — Missing deferred dequeue evidence") == 1
    finding = report.split("### U1")[1].split("## 3. Rules")[0]
    assert "[`destroy`](#evidence-destroy)" in finding and "[`reenqueue`](#evidence-reenqueue)" in finding
    assert report.split("## 4. Evidence by kfunc")[1].count("(#finding-u1)") == 2


def test_metadata_and_recorded_runtime_evidence_use_selected_build(tmp_path):
    config = tmp_path / "kernel.config"
    config.write_text(
        '# Linux/arm64 7.1.0 Kernel Configuration\nCONFIG_PROVE_LOCKING=y\n'
        'CONFIG_DEBUG_LOCK_ALLOC=y\nCONFIG_PROVE_RCU=y\nCONFIG_EXT_SUB_SCHED=y\n'
        'CONFIG_LOCALVERSION="-p7-lockdep"\nCONFIG_CC_VERSION_TEXT="clang 21"\n'
    )
    commit_file = tmp_path / "SOURCE_COMMIT"
    commit_file.write_text(BUNDLED_COMMIT + "\n")
    inv3 = Invariant("inv3", "Affinity", "", frozenset(), [Rule("3.3", "Check lock"), Runtime("3.4", "Check at runtime")])
    bad = observation(
        "3.3", status="FAIL", ctx="syscall", held=("rcu",), where="scx_task_sched ext_internal.h:1396",
        reason_id=J31_REASON,
    )
    name = "scx_bpf_select_cpu_and"
    inv2 = Invariant("inv2", "Destruction", "", frozenset(), [Rule("2.2", "Check destruction")])
    invs = [inv2, inv3]
    results = {
        (name, inv2.id): verdict(name, inv2.id, "N/A"),
        (name, inv3.id): verdict(name, inv3.id, "VIOLATED", checks=(bad,)),
    }
    report = markdown(invs, results, Build.load(tmp_path, 4096))
    assert "Linux 7.1.0-p7-lockdep (`8cd9520d35a6`) · arm64 · lockdep enabled · PROVE_RCU enabled" in report
    assert "Preprocessed with clang 21." in report and "`4,096`" in report
    assert "96,691 idle returns" in report and "the lockdep warning at `ext_internal.h:1398`" in report
    assert "Recorded VM evidence (2026-12-10)" in report
    assert "metadata are compatible with the recorded VM build" in report
    assert "used on December 10, 2026" in report
    assert "`p7_inuse` observed refusal of nonempty destruction" in report
    assert "**x86_64 VM (2026-12-13).** All three cases passed, including `p7_reuse`" in report
    assert "x86-64 lab VM" not in report
    altered = replace(Build.load(tmp_path, 4096), prove_rcu=False)
    report = markdown(invs, results, altered)
    assert "96,691" not in report and "Recorded VM evidence" not in report
    commit_file.write_text("01234567890123456789\n")
    report = markdown(invs, results, Build.load(tmp_path, 20))
    assert "012345678901" in report and "8cd9520d35a6" not in report
    assert "Recorded VM evidence" not in report and "96,691" not in report


def test_formal_metadata_covers_team_premises_and_keeps_runtime_result_out_of_rule():
    inv1, inv2, inv3 = all_invariants(None)
    assert "RCU read-side section" in inv1.formal.scope
    assert "wraparound" in inv1.formal.notation and "allocation" in inv1.formal.notation
    assert r"[t_0(q),t_1(q))" in inv2.formal.formula
    assert "separate allocation" in inv2.formal.notation
    assert r"\operatorname{rcuWithinPiLock}" in inv3.formal.formula
    assert r"\operatorname{online}" in inv3.formal.formula
    rule = next(r for r in inv3.rules if r.id == "3.4")
    assert rule.test == "tests/runtime/p7_select_cpu_affinity"


def test_inv2_assumptions_precede_rules_and_link_to_assumed_evidence():
    inv2 = Invariant("inv2", "Destruction", "", frozenset(), [Rule("R2", "Count"), Rule("R9", "Lifetime")],
                    assumptions={"A1": "The count fits.", "A3": "The reader finishes before free."})
    checked = [Check(rule.id, "OK", "fixture", "checked", origin_kind="structural")
               for rule in inv2.rules]
    checked.extend((
        Check("R2", "OK", "count", "the bound is a premise", reason_id="A1",
              origin_kind="structural"),
        Check("R9", "OK", "deferred pop", "last use remains open", reason_id="A3",
              origin_kind="structural"),
        Check("R9", "OK", "verifier", "audited", origin_kind="structural", witness_kind="source-review"),
    ))
    results = {("root", "inv2"): verdict("root", "inv2", checks=checked)}
    report = markdown([inv2], results, Build(4096))
    rules = report.split("## 3. Rules")[1].split("## 4. Evidence by kfunc")[0]

    assert "Conditional verdict — HOLDS under the stated assumptions" in rules
    assert "Unconditional verdict" not in rules
    assert rules.index("#### Proof assumptions") < rules.index("| Rule |")
    assert all(f"**{identifier}**" in rules for identifier in inv2.assumptions)
    assert "| HOLDS | [A1](#inv2-assumption-a1) |" in rules
    assert "| HOLDS | [A3](#inv2-assumption-a3) |" in rules
    assert "| Source review | audited |" in rules

    checked.append(Check("R9", "INCOMPLETE", "verifier", "review missing", origin_kind="structural"))
    report = markdown([inv2], {("root", "inv2"): verdict("root", "inv2", "INCOMPLETE", checks=checked)}, Build(4096))
    assert "Conditional verdict — INCOMPLETE" in report


def test_markdown_keeps_same_site_lock_and_flag_requirements_with_their_contexts():
    nonlocal_dsq = observation(
        ctx="non-local", requirements=("scx_dispatch_q.lock",), held=("rq.__lock", "scx_dispatch_q.lock"),
        what="enqueue stamp", via=("producer", "remote_stamp"),
    )
    local = replace(nonlocal_dsq, ctx="local", requirements=("rq.__lock",), held=("rq.__lock",),
                    via=("producer", "local_stamp"))
    rq = observation(
        "3.2", ctx="rq_locked", held=("rq.__lock",), requirements=("$eq:locked_rq",),
        what="validate affinity", via=("selector", "rq_affinity"),
    )
    pi = replace(rq, ctx="select_cpu", held=("task_struct.pi_lock",), requirements=("$ret:task_ok",),
                 via=("selector", "pi_affinity"))
    invs = [
        Invariant("inv1", "Iterator", "", frozenset(), [LockAt("1.1", "Lock")]),
        Invariant("inv3", "Affinity", "", frozenset(), [FlagAt("3.2", "Flag")]),
    ]
    results = {
        ("root", "inv1"): verdict("root", "inv1", checks=(local, nonlocal_dsq)),
        ("root", "inv3"): verdict("root", "inv3", checks=(pi, rq)),
    }
    report = markdown(invs, results, Build(4096))
    evidence = report.split("## 4. Evidence by kfunc")[1].splitlines()
    local_row, = [row for row in evidence if "| local · " in row]
    nonlocal_row, = [row for row in evidence if "| non-local · " in row]
    rq_row, = [row for row in evidence if "| rq_locked · " in row]
    pi_row, = [row for row in evidence if "| select_cpu · " in row]
    assert not any("_stamp`" in row or "_affinity`" in row for row in evidence)
    assert "local · held `rq.__lock`" in local_row and "Required `rq.__lock`" in local_row
    assert "scx_dispatch_q.lock" not in local_row
    assert "non-local · held `rq.__lock`, `scx_dispatch_q.lock`" in nonlocal_row
    assert "Required `scx_dispatch_q.lock`" in nonlocal_row
    assert "rq_locked · held `rq.__lock`" in rq_row and "Required `$eq:locked_rq`" in rq_row
    assert "$ret:task_ok" not in rq_row and "$eq:locked_rq" not in pi_row
    assert "select_cpu · held `task_struct.pi_lock`" in pi_row and "Required `$ret:task_ok`" in pi_row


def test_shared_reason_preserves_observation_owners_requirements_and_unresolved_paths():
    inv = Invariant("inv2", "Destruction", "", frozenset(), [Rule("2.3", "Ordering")])
    first = observation(
        "2.3", status="OK", reason_id="global-dsq-fallback", justification="The shared explanation.",
        origin_kind="deferred", origin="request a", consumer="consume", ctx="producer_a_ctx",
        requirements=("first requirement",), held=("rq.__lock",), entry_locks=("initial_a",),
        via=("consumer", "first_witness"), flags=(("path_condition", 1),),
    )
    second = replace(first, origin="request b", ctx="producer_b_ctx", requirements=("second requirement",),
                     held=("custom.lock",), entry_locks=("initial_b",), via=("consumer", "second_witness"),
                     flags=(("path_condition", 0),))
    diagnostic = replace(first, rule="", status="INCOMPLETE", reason_id="", justification="", held=(),
                         what="Unable to infer the entry state", requirements=("missing stage",))
    results = {
        ("a", "inv2"): verdict("a", "inv2", checks=(first,)),
        ("b", "inv2"): verdict("b", "inv2", "INCOMPLETE", checks=(second, diagnostic)),
    }
    report = markdown([inv], results, Build(4096))
    findings = report.split("## 2. Findings")[1].split("## 3. Rules")[0]
    a_row, = [row for row in findings.splitlines() if "`first_witness`" in row]
    b_row, = [row for row in findings.splitlines() if "`second_witness`" in row]
    assert "[`a`](#evidence-a)" in a_row and "[`b`](#evidence-b)" not in a_row
    assert "producer_a_ctx · deferred via consume · inferred entry locks {initial_a}" in a_row
    assert "origin `request a` · flags `path_condition=1`" in a_row
    assert "`first requirement` | `rq.__lock` |" in a_row
    assert "[`b`](#evidence-b)" in b_row and "[`a`](#evidence-a)" not in b_row
    assert "producer_b_ctx · deferred via consume · inferred entry locks {initial_b}" in b_row
    assert "origin `request b` · flags `path_condition=0`" in b_row
    assert "`second requirement` | `custom.lock` |" in b_row
    assert findings.count("The shared explanation.") == 1
    assert "| Coverage | INCOMPLETE |" in report and "Required `missing stage`" in report
    assert "None observed" not in next(row for row in report.splitlines() if "Unable to infer" in row)
    full = "\n".join(explain(results["b", "inv2"], full=True))
    assert "Origin: request b." in full and "Reason ID: global-dsq-fallback." in full


def test_iterator_shared_evidence_describes_the_inspected_patterns():
    inv = Invariant("inv1", "Iterator", "", frozenset(), [Structural("1.5", "Compare"), Structural("1.6", "Move")])
    cmp = Check("1.5", "OK", "next ext.c:30", "newer tasks are skipped", origin_kind="structural")
    move = Check("1.6", "OK", "next ext.c:31", "the cursor is moved after the returned task", origin_kind="structural")
    results = {("next", "inv1"): verdict("next", "inv1", checks=(cmp, move))}
    report = markdown([inv], results, Build(4096))
    assert "Found a `u32_before()` call on a source line" in report
    assert "Found a `list_move()` or `list_move_tail()` call on a source line" in report
    assert "newer tasks are skipped" not in report
    assert "moved after the returned task" not in report


def test_check_full_implies_detail_for_multiple_kfuncs(monkeypatch, capsys):
    inv = Invariant("inv1", "Iterator", "", frozenset(), [Rule("1.1", "Rule")])
    check = observation(flags=(("is_local", 1),))
    checks = [check, replace(check, site=("check", 7))]
    outcomes = {(name, "inv1"): verdict(name, "inv1", checks=checks) for name in ("a", "b")}
    monkeypatch.setattr(cli, "_run_checks", lambda *_: ([inv], outcomes, set()))
    assert cli.main(["check", "a", "b", "--full"]) == 0
    output = capsys.readouterr().out
    assert output.count("Observation flags: is_local=1.") == 4
    assert output.count("Site ID: check:0.") == 2
    assert output.count("Site ID: check:7.") == 2


def test_inv2_structural_rows_show_in_the_kfuncs_that_reach_their_site():
    inv = Invariant("inv2", "Destruction", "", frozenset(), [Structural("R1", "Init"), Structural("R3", "Destroy")])
    init = Check("R1", "OK", "init_dsq ext.c:10", "Zero initialization", origin_kind="structural")
    destroy = Check("R3", "OK", "destroy_dsq ext.c:20", "Same lock hold", origin_kind="structural")
    results = {
        ("create", "inv2"): verdict("create", "inv2", checks=(replace(init, kfunc_specific=True), destroy)),
        ("destroy", "inv2"): verdict("destroy", "inv2", checks=(init, replace(destroy, kfunc_specific=True))),
    }
    report = markdown([inv], results, Build(4096))
    create = report.split("### `create`")[1].split("[Back to results]")[0]
    destroy_section = report.split("### `destroy`")[1].split("[Back to results]")[0]
    assert "`init_dsq ext.c:10` | Zero initialization |" in create
    assert "destroy_dsq" not in create and "| [R3](#rule-R3) | OK | Shared |" in create
    assert "`destroy_dsq ext.c:20` | Same lock hold |" in destroy_section
    assert "init_dsq" not in destroy_section and "| [R1](#rule-R1) | OK | Shared |" in destroy_section
    shared = report.split("#### Shared Inv2 evidence")[1]
    assert "`init_dsq ext.c:10`" in shared and "`destroy_dsq ext.c:20`" in shared
    assert "| Required |" not in shared and "| Held |" not in shared


def test_engine_marks_structural_checks_only_for_kfuncs_reaching_their_site():
    from pathlib import Path

    from scxcheck.invariants.engine import Engine
    from scxcheck.program import Program
    from scxcheck.session import Session

    s = Session()
    s.program = Program(Path(__file__).resolve().parent / "fixtures", ("deferred.c",))
    s.contexts_of = lambda _: {"unlocked": []}
    rule = Structural("s", "audit", check=lambda _: [
        Check("s", "OK", "enqueue deferred_idioms.c:38", "Enqueue audited"),
        Check("s", "OK", "scx_exit deferred_idioms.c:21", "Abort audited"),
    ])
    inv = Invariant("inv2", "Test", "", frozenset({("write", "dsq.nr")}), [rule],
                    per_kfunc_structural=True)
    engine = Engine(s)
    verdict = engine.check(inv, "kernel_entry")
    marked = {c.what: c.kfunc_specific for c in verdict.checks if c.origin_kind == "structural"}
    assert marked == {"Enqueue audited": True, "Abort audited": False}
    unmarked = engine.check(replace(inv, per_kfunc_structural=False), "kernel_entry")
    assert not any(c.kfunc_specific for c in unmarked.checks)
    assert unmarked.static_status == verdict.static_status


def test_findings_merge_contexts_and_state_constant_columns_once():
    fail = observation("3.3", status="FAIL", ctx="syscall", held=("rcu",), where="sched ext.c:9",
                       requirements=("rq.__lock", "task_struct.pi_lock"), reason_id="lockdep:sched")
    unlocked = replace(fail, ctx="unlocked")
    ok = replace(fail, status="OK", ctx="rq_locked", held=("rcu", "rq.__lock"), reason_id="")
    inv = Invariant("inv3", "Affinity", "", frozenset(), [Rule("3.3", "Lockdep")])
    report = markdown([inv], {("sel", "inv3"): verdict("sel", "inv3", "VIOLATED", checks=(fail, unlocked, ok))},
                      Build(4096))
    finding = report.split("### V1")[1].split("## 3. Rules")[0]
    assert "**Site** `sched ext.c:9`" in finding and "**Witness** Representative call chain" in finding
    assert "| FAIL | syscall, unlocked | `rcu` |" in finding
    assert "| OK | rq_locked | `rcu`, `rq.__lock` |" in finding
    assert "| kfuncs |" not in finding


def test_recorded_vm_evidence_names_test_files_without_doc_links():
    build = Build(4096, version="7.1.0", arch="arm64", commit=BUNDLED_COMMIT, lockdep="enabled",
                  prove_rcu=True, localversion="-p7-lockdep", sub_sched=True)
    assert build.compatible_with_recorded_vm
    runtime = Runtime("3.4", "Affinity", test="tests/runtime/p7_select_cpu_affinity")
    invs = [Invariant("inv2", "Destruction", "", frozenset(), [Rule("R1", "Rule")]),
            Invariant("inv3", "Affinity", "", frozenset(), [Rule("3.3", "Lock"), runtime])]
    report = markdown(invs, {("root", inv.id): verdict("root", inv.id) for inv in invs}, build)
    assert "Test: `tests/runtime/p7_destroy_dsq.c`." in report
    assert "Test: `tests/runtime/p7_select_cpu_affinity.c`." in report
    assert "09-runtime" not in report and ".md#" not in report and ".md)" not in report
