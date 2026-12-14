"""Render checker observations as terminal text or a linked Markdown report."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import re

from .base import Check, Invariant, LockAt, Lockdep, Runtime, Verdict, static_verdict_of

BUNDLED_COMMIT = "8cd9520d35a6c38db6567e97dd93b1f11f185dc6"
J31_REASON = "lockdep:scx_task_sched:ext_internal.h:1396"
STATIC_STATUSES = ("HOLDS", "JUSTIFIED", "VIOLATED", "INCOMPLETE", "N/A")
STATUS_ORDER = {"FAIL": 0, "INCOMPLETE": 1, "JUSTIFIED": 2, "OK": 3, "EXEMPT": 4}
FINDING_LABELS = {
    "V": "violation",
    "J": "justification",
    "R": "verified route",
    "U": "unresolved obligation",
}
FINDING_TITLES = {
    "global-dsq-fallback": "Global DSQ fallback",
    "local-dsq": "Local DSQ under a foreign lock",
}
SHARED_ROUTES = {"global-dsq-fallback", "local-dsq"}


@dataclass(frozen=True)
class Build:
    state_limit: int
    version: str = ""
    arch: str = ""
    commit: str = ""
    compiler: str = ""
    lockdep: str = "unknown"
    prove_rcu: bool | None = None
    runtime_doc: str = "09-runtime.md"
    localversion: str = ""
    sub_sched: bool = False

    @property
    def compatible_with_recorded_vm(self) -> bool:
        """Compare the selected source and configuration metadata with the historic run."""
        return (self.commit == BUNDLED_COMMIT and self.version == "7.1.0"
                and self.localversion == "-p7-lockdep"
                and self.arch == "arm64" and self.lockdep == "enabled" and self.prove_rcu is True and self.sub_sched)

    @classmethod
    def load(cls, pre: Path, state_limit: int, runtime_doc: str = "09-runtime.md") -> Build:
        config = pre / "kernel.config"
        metadata = pre / "SOURCE_COMMIT"
        text = config.read_text() if config.is_file() else ""
        values = dict(re.findall(r"^(CONFIG_\w+)=(.*)$", text, re.MULTILINE))
        heading = re.search(r"^# Linux/(\S+)\s+(\S+) Kernel Configuration$", text, re.MULTILINE)
        arch, version = heading.groups() if heading else ("", "")
        if values.get("CONFIG_PROVE_LOCKING") == "y" and values.get("CONFIG_DEBUG_LOCK_ALLOC") == "y":
            lockdep = "enabled"
        elif values.get("CONFIG_LOCKDEP") == "y":
            lockdep = "enabled (without PROVE_LOCKING)"
        elif "# CONFIG_PROVE_LOCKING is not set" in text or "# CONFIG_LOCKDEP is not set" in text:
            lockdep = "disabled"
        else:
            lockdep = "unknown"
        return cls(
            state_limit,
            version,
            arch,
            metadata.read_text().strip() if metadata.is_file() else "",
            values.get("CONFIG_CC_VERSION_TEXT", "").strip('"'),
            lockdep,
            values.get("CONFIG_PROVE_RCU") == "y" if text else None,
            runtime_doc,
            localversion=values.get("CONFIG_LOCALVERSION", "").strip('"'),
            sub_sched=values.get("CONFIG_EXT_SUB_SCHED") == "y",
        )


def _rule_order(rule: str) -> tuple:
    return tuple((0, int(part)) if part.isdecimal() else (1, part) for part in rule.split("."))


def _evidence_key(check: Check) -> tuple:
    """Keep the context, held locks, witness, and their producer on one record."""
    return (
        check.rule, check.status, check.requirements, check.what, check.reason_id, check.justification,
        check.origin_kind, check.origin, check.consumer, check.entry_locks, check.ctx, check.held,
        check.flags, check.via, check.witness_kind,
        (check.where, check.site) if check.status != "OK" else (),
    )


def group(checks: list[Check], *, full: bool = False) -> list[list[Check]]:
    """Group observations only when they support the same displayed claim."""
    groups: dict[tuple, dict[tuple, Check]] = {}
    for check in checks:
        key = check.evidence_key() if full else _evidence_key(check)
        sites = groups.setdefault(key, {})
        sites.setdefault((check.where, check.site), check)

    result = [sorted(sites.values(), key=lambda c: (c.where, c.site or ("", -1))) for sites in groups.values()]
    return sorted(result, key=lambda g: (
        _rule_order(g[0].rule), STATUS_ORDER.get(g[0].status, 99),
        g[0].where, g[0].ctx, g[0].held, g[0].via, g[0].what, g[0].reason_id,
    ))


def _context(check: Check) -> str:
    if check.consumer:
        details = [f"deferred via {check.consumer}"]
        if check.ctx and check.ctx != f"via:{check.consumer}":
            details.insert(0, check.ctx)
        if check.entry_locks:
            details.append(f"inferred entry locks {{{', '.join(check.entry_locks)}}}")
        return " · ".join(details)
    return check.ctx


def _check_site(checks: list[Check], *, compact: bool = False) -> str:
    labels = tuple(dict.fromkeys(c.where for c in checks if c.where))
    if compact and len(labels) > 2:
        return ", ".join(labels[:2]) + f" (+{len(labels) - 2} equivalent sites)"
    return ", ".join(labels)


def explain(v: Verdict, full: bool = False) -> list[str]:
    """Detailed terminal evidence for a verdict."""
    if v.static_status == "N/A":
        return ["No applicable state access on the analyzed direct or deferred paths."]
    lines = []
    if v.contexts:
        lines.append(f"Contexts: {', '.join(v.contexts)}.")
    if v.consumer_edges:
        consumers = sorted({edge.consumer for edge in v.consumer_edges})
        lines.append(f"Deferred consumers: {', '.join(consumers)}.")
    if _structural_only(v.checks):
        lines.append("Structural checks only.")
    for observations in group(v.checks, full=full):
        check = observations[0]
        site = _check_site(observations, compact=not full)
        line = f"- {check.rule or 'Coverage'} {check.status}" + (f" at {site}" if site else "") + f": {_rule_what(check)}."
        if context := _context(check):
            line += f" Context: {context}."
        if check.requirements and check.status != "EXEMPT":
            line += f" Requirements: {', '.join(check.requirements)}."
        if _shows_held(check):
            line += f" Held: {{{', '.join(check.held)}}}."
        if check.via:
            line += f" {_witness_label(check)}: {' -> '.join(check.via)}."
        if full and check.site:
            function, discriminator = check.site
            line += f" Site ID: {function}:{discriminator}."
        if full and check.origin:
            line += f" Origin: {check.origin}."
        if full and check.flags:
            line += " Observation flags: " + ", ".join(f"{key}={value}" for key, value in check.flags) + "."
        if full and check.reason_id:
            line += f" Reason ID: {check.reason_id}."
        if check.justification:
            line += f" Reason: {check.justification}"
        lines.append(line)
    for rule in v.runtime:
        lines.append(f"- {rule.id} RUNTIME: {rule.text} Test: {rule.test}.")
    return lines


def _cell(text: str) -> str:
    escaped = re.sub(r"(?<!\\)(?:\\\\)*\|", lambda m: m[0][:-1] + r"\|", text)
    return escaped.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br>")


def _table(header: tuple[str, ...], rows, align: tuple[str, ...] = ()) -> list[str]:
    def row(values):
        return "| " + " | ".join(_cell(v) for v in values) + " |"
    rule = tuple(align[i] if i < len(align) else "---" for i in range(len(header)))
    return [row(header), row(rule), *(row(values) for values in rows)]


def _compact_table(header: tuple[str, ...], rows) -> list[str]:
    """A table without the columns that are empty in every row."""
    rows = [tuple(values) for values in rows]
    keep = [i for i in range(len(header)) if i == 0 or any(values[i] for values in rows)]
    return _table(tuple(header[i] for i in keep), (tuple(values[i] for i in keep) for values in rows))


def _code(value: str) -> str:
    ticks = "`" * (1 + max((len(m.group()) for m in re.finditer(r"`+", value)), default=0))
    padding = " " if value.startswith(("`", " ")) or value.endswith(("`", " ")) else ""
    return f"{ticks}{padding}{value}{padding}{ticks}"


def _link(label: str, target: str) -> str:
    return f"[{label}](#{target})"


def _anchor(target: str) -> str:
    return f'<a name="{target}"></a>'


def _rule_anchor(rule: str) -> str:
    return "rule-" + rule.replace(".", "-")


def _kfunc_anchor(kfunc: str) -> str:
    return "evidence-" + kfunc


def _rule_link(rule: str) -> str:
    return _link(rule, _rule_anchor(rule)) if rule else "Coverage"


def _section(out: list[str], target: str, heading: str) -> None:
    out.extend([_anchor(target), f"## {heading}", ""])


def _short(inv: Invariant) -> str:
    return inv.id.capitalize() if inv.id.startswith("inv") else inv.id


def _verdict_text(v: Verdict) -> str:
    return v.static_status + (" + RUNTIME" if v.runtime else "")


def _displays(v: Verdict) -> bool:
    return v.static_status != "N/A" or bool(v.runtime)


def _styled_verdict(v: Verdict) -> str:
    text = _verdict_text(v)
    return f"**{text}**" if v.static_status == "VIOLATED" else text


def _structural_only(checks: list[Check]) -> bool:
    return (any(c.origin_kind == "structural" for c in checks)
            and all(c.origin_kind == "structural" or c.status == "EXEMPT" for c in checks))


def _shows_held(check: Check) -> bool:
    return bool(check.held or (check.ctx and check.origin_kind in {"direct", "deferred"}
                              and check.status not in {"EXEMPT", "INCOMPLETE"}))


def _locks(check: Check) -> str:
    if check.held:
        return ", ".join(_code(lock) for lock in check.held)
    if _shows_held(check):
        return "None observed"
    return ""


def _witness_label(check: Check) -> str:
    return {"representative": "Representative call chain", "cfg": "CFG path"}.get(check.witness_kind, "Witness")


def _path(check: Check) -> str:
    return (f"{_witness_label(check)} {' → '.join(_code(point) for point in check.via)}"
            if check.via else "")


def _markdown_context(check: Check) -> str:
    details = [_context(check)]
    if check.origin not in {"", "kfunc", "structural", f"deferred -> {check.consumer}"}:
        details.append(f"origin {_code(check.origin)}")
    if check.flags:
        flags = ", ".join(_code(f"{key}={value}") for key, value in check.flags)
        details.append(f"flags {flags}")
    return " · ".join(detail for detail in details if detail)


def _rule_what(check: Check) -> str:
    if check.origin_kind == "structural" and check.rule in {"1.5", "1.6"}:
        pattern = {
            "1.5": "a `u32_before()` call on a source line that reads `cursor->priv` and `p->scx.dsq_seq`",
            "1.6": "a `list_move()` or `list_move_tail()` call on a source line that references `cursor`",
        }[check.rule]
        if check.status == "OK":
            return f"Found {pattern}"
        return f"Could not verify {pattern}"
    return check.what.removesuffix(".")


@dataclass
class Finding:
    prefix: str
    invariant: str
    rule: str
    reason: str
    checks: list[tuple[str, Check]]
    id: str = ""
    premise: bool = False  # the reason is a stated proof assumption

    @property
    def target(self) -> str:
        return "finding-" + self.id.lower()

    @property
    def title(self) -> str:
        if self.is_j31:
            return "Missing task lock"
        if self.premise:
            return f"Assumption {self.reason}"
        if self.reason in FINDING_TITLES:
            return FINDING_TITLES[self.reason]
        return _rule_what(self.checks[0][1])

    @property
    def is_j31(self) -> bool:
        return (
            self.prefix == "V" and self.invariant == "inv3" and self.rule == "3.3"
            and self.reason == J31_REASON
            and any(
                name == "scx_bpf_select_cpu_and" and check.ctx == "syscall"
                for name, check in self.checks
            )
        )


def _obligation(check: Check) -> tuple:
    return check.where, check.site, check.requirements, check.what


def _finding_key(invariant: str, check: Check) -> tuple | None:
    if check.status == "FAIL":
        prefix = "V"
    elif check.status == "JUSTIFIED":
        prefix = "J"
    elif check.status == "OK" and check.reason_id in SHARED_ROUTES:
        prefix = "R"
    elif check.status == "INCOMPLETE" and check.reason_id:
        prefix = "U"
    else:
        return None
    if check.reason_id:
        return prefix, invariant, check.rule, check.reason_id, ()
    return prefix, invariant, check.rule, "", (*_obligation(check), check.justification)


def _findings(verdicts: dict[tuple[str, str], Verdict]) -> dict[tuple, Finding]:
    findings: dict[tuple, Finding] = {}
    for (kfunc, inv), verdict in sorted(verdicts.items()):
        for check in verdict.checks:
            if (key := _finding_key(inv, check)) is not None:
                finding = findings.setdefault(key, Finding(*key[:4], []))
                finding.checks.append((kfunc, check))
    counts: Counter = Counter()
    order = {prefix: pos for pos, prefix in enumerate(FINDING_LABELS)}
    ordered = {}
    for key, finding in sorted(findings.items(), key=lambda row: (
        order[row[1].prefix], row[1].invariant, _rule_order(row[1].rule), row[1].reason, repr(row[0][4]),
    )):
        counts[finding.prefix] += 1
        finding.id = f"{finding.prefix}{counts[finding.prefix]}"
        ordered[key] = finding
    return ordered


def _finding_rows(finding: Finding, verdicts: dict[tuple[str, str], Verdict], alternatives: bool,
                  show_explanations: bool, show_reasons: bool):
    checks = list(finding.checks)
    if finding.prefix == "V":
        sites: dict[str, set[tuple]] = {}
        for name, check in finding.checks:
            sites.setdefault(name, set()).add(_obligation(check))
        for kfunc, obligations in sites.items():
            checks.extend(
                (kfunc, c) for c in verdicts[kfunc, finding.invariant].checks
                if c.rule == finding.rule and c.status == "OK" and _obligation(c) in obligations
            )
    owners: dict[tuple, set[str]] = {}
    for name, check in checks:
        owners.setdefault(check.evidence_key(), set()).add(name)
    total_owners = {name for name, _ in finding.checks}
    for observations in group([check for _, check in checks], full=finding.prefix != "R"):
        first = observations[0]
        # Different groups of kfuncs may reach different sites on the same shared route.
        sites_by_owner: dict[tuple[str, ...], list[Check]] = {}
        for check in observations:
            names = tuple(sorted(owners[check.evidence_key()]))
            sites_by_owner.setdefault(names, []).append(check)
        for names, sites in sorted(sites_by_owner.items()):
            name_links = (_kfunc_links(names) if set(names) != total_owners or len(total_owners) == 1
                          else "All listed kfuncs")
            if first.origin_kind == "structural":
                name_links = f"Shared check for {name_links}"
            row = (
                first.status, name_links, _cell_code_site(sites), _markdown_context(first),
                _requirements(first, alternatives=alternatives), _locks(first), _path(first),
            )
            if show_explanations:
                row += (_rule_what(first),)
            if show_reasons:
                row += (first.justification,)
            yield row


def _cell_code_site(checks: list[Check]) -> str:
    sites = list(dict.fromkeys(c.where for c in checks if c.where))
    result = ", ".join(_code(site) for site in sites[:2])
    if len(sites) > 2:
        result += f" (+{len(sites) - 2} equivalent sites)"
    return result


def _requirements(check: Check, *, alternatives: bool) -> str:
    if check.status == "EXEMPT":
        return ""
    return (" or " if alternatives else ", ").join(_code(r) for r in check.requirements)


def _lock_alternatives(invs: list[Invariant]) -> set[tuple[str, str]]:
    return {(inv.id, rule.id) for inv in invs for rule in inv.rules if isinstance(rule, (LockAt, Lockdep))}


def _kfunc_links(names) -> str:
    return ", ".join(_link(_code(name), _kfunc_anchor(name)) for name in names)


def _owners(names: list[str], applicable: set[str], invariant: str) -> str:
    """Link the kfuncs of a finding, or name the group when it is every applicable kfunc."""
    if len(names) > 3 and set(names) == applicable:
        return f"all {len(names)} {invariant.capitalize()}-applicable kfuncs ({_link('results', '1-results')})"
    return _kfunc_links(names)


def _finding_table(header: tuple[str, ...], rows) -> list[str]:
    """Merge rows that differ only in context, and state constant columns once above the table."""
    context = header.index("Context")
    merged: dict[tuple, list[str]] = {}
    for values in rows:
        key = tuple(value for i, value in enumerate(values) if i != context)
        merged.setdefault(key, []).append(values[context])
    table = []
    for key, contexts in merged.items():
        values = list(key)
        values.insert(context, ", ".join(dict.fromkeys(c for c in contexts if c)))
        table.append(tuple(values))
    constant = set()
    if len(table) > 1:
        constant = {i for i, name in enumerate(header)
                    if name != "Check" and len({values[i] for values in table}) == 1}
    facts = [f"**{header[i]}** {table[0][i]}" for i in sorted(constant)
             if table[0][i] and header[i] != "kfuncs"]
    keep = [i for i in range(len(header)) if i not in constant]
    out = [" · ".join(facts), ""] if facts else []
    out.extend(_compact_table(tuple(header[i] for i in keep), (tuple(v[i] for i in keep) for v in table)))
    return out


def _render_findings(out: list[str], findings: dict[tuple, Finding], invs: list[Invariant],
                     verdicts: dict, build: Build) -> None:
    totals = Counter(f.prefix for f in findings.values())
    pieces = [
        f"{totals[prefix]} {label}{'s' if totals[prefix] != 1 else ''}"
        for prefix, label in FINDING_LABELS.items()
        if prefix in {"V", "J"} or prefix in totals
    ]
    _section(out, "2-findings", "2. Findings")
    out.extend([
        "**" + " · ".join(pieces) + "**. Each entry explains one distinct failure or exception. "
        "Follow the kfunc links for the other checks on each path.", "",
    ])
    lock_alternatives = _lock_alternatives(invs)
    applicable = {inv.id: {name for (name, identifier), v in verdicts.items()
                           if identifier == inv.id and v.static_status != "N/A"} for inv in invs}
    for finding in findings.values():
        names = sorted({name for name, _ in finding.checks})
        status = {"V": "VIOLATED", "J": "JUSTIFIED", "R": "OK", "U": "INCOMPLETE"}[finding.prefix]
        out.extend([
            _anchor(finding.target),
            f"### {finding.id} — {finding.title}", "",
            f"**{status}** · {finding.invariant.capitalize()} · Rule {_rule_link(finding.rule)} · "
            + _owners(names, applicable[finding.invariant], finding.invariant), "",
        ])
        descriptions = {_rule_what(check) for _, check in finding.checks}
        reasons = {c.justification for _, c in finding.checks}
        description_label = "Open obligation" if finding.premise or finding.prefix == "U" else "Analyzer evidence"
        reason_label = "Manual reasoning" if finding.prefix == "J" else "Checked route"
        if len(descriptions) == 1:
            out.extend([f"**{description_label}** — {next(iter(descriptions))}.", ""])
        if finding.premise:
            sites = sorted({check.where for _, check in finding.checks if check.where})
            if sites:
                out.extend(["**Site** — " + ", ".join(_code(site) for site in sites), ""])
            out.extend([_link("Stated assumption " + finding.reason,
                              _assumption_anchor(finding.invariant, finding.reason)), ""])
            continue
        header = ("Check", "kfuncs", "Site", "Context", "Required", "Held", "Witness")
        show_explanations = len(descriptions) > 1
        if show_explanations:
            header += (description_label,)
        show_reasons = len(reasons) > 1
        if show_reasons:
            header += (reason_label,)
        out.extend(_finding_table(
            header, list(_finding_rows(finding, verdicts, (finding.invariant, finding.rule) in lock_alternatives,
                                       show_explanations, show_reasons)),
        ))
        out.append("")
        if not show_reasons and (reason := next(iter(reasons))):
            out.extend([f"**{reason_label}** — {reason}", ""])
        if finding.is_j31 and build.compatible_with_recorded_vm:
            out.extend([
                "**Recorded VM evidence (2026-12-10)** — The syscall case of `p7_sub_select_cpu` triggered "
                "the lockdep warning at `ext_internal.h:1398` on the recorded VM build. "
                "[Runtime log and context](" + build.runtime_doc + "#j31-confirmed-p7_sub_select_cpu)",
                "",
            ])


def _render_results(out: list[str], invs: list[Invariant], verdicts: dict, names: list[str]) -> None:
    _section(out, "1-results", "1. Results")
    rows = []
    totals: dict[str, Counter] = {inv.id: Counter() for inv in invs}
    for name in names:
        row = [_code(name)]
        for inv in invs:
            verdict = verdicts[name, inv.id]
            label = _styled_verdict(verdict)
            row.append(_link(label, _kfunc_anchor(name)) if _displays(verdict) else label)
            totals[inv.id][verdict.static_status] += 1
            totals[inv.id]["runtime"] += bool(verdict.runtime)
        rows.append(tuple(row))
    out.extend(_table(("kfunc", *(f"{_short(inv)} · {inv.title}" for inv in invs)), rows))
    columns = tuple(status for status in STATIC_STATUSES if status != "INCOMPLETE" or any(
        counts[status] for counts in totals.values()
    ))
    out.extend(["", "### Summary", ""])
    out.extend(_table(
        ("Invariant", *columns, "Runtime required"),
        ((_short(inv), *(str(totals[inv.id][status]) for status in columns), str(totals[inv.id]["runtime"]))
         for inv in invs),
        align=("---", *("---:" for _ in columns), "---:"),
    ))
    legend = [
        ("HOLDS", "Applicable static checks passed or had explicit exemptions within the analysis model and its stated assumptions."),
        ("JUSTIFIED", "The verdict relies on a documented manual justification of a case the analysis cannot rule out."),
        ("VIOLATED", "A static check failed without a matching justification."),
        ("N/A", "Scope analysis found no applicable direct or deferred effect or expected entry point."),
        ("+ RUNTIME", "An independent property requires runtime validation. This column overlaps the static outcomes."),
    ]
    if "INCOMPLETE" in columns:
        legend.insert(3, ("INCOMPLETE", "An applicable check is missing evidence or has an unresolved observation."))
    out.extend(["", *_table(("Verdict", "Meaning"), legend), ""])


def _render_statement(out: list[str], inv: Invariant) -> None:
    formal = inv.formal
    out.extend([f"**{_short(inv)} — {inv.title}.** {formal.statement if formal else inv.summary}", ""])
    if formal:
        out.extend(["$$", formal.formula, "$$", "", formal.notation, "", formal.scope, ""])


def _assumption_anchor(invariant: str, identifier: str) -> str:
    return f"{invariant}-assumption-{identifier.lower()}"


def _rules_with_assumptions(out: list[str], inv: Invariant, verdicts: dict) -> None:
    checks = [c for (_, identifier), v in verdicts.items() if identifier == inv.id for c in v.checks]
    conditional = static_verdict_of(checks, True, [])
    if conditional in ("HOLDS", "JUSTIFIED"):
        conditional = "HOLDS under the stated assumptions"
    out.extend([
        f"**Conditional verdict — {conditional}.**",
        "",
        "#### Proof assumptions",
        "",
    ])
    linked = {c.reason_id for c in checks}
    for identifier, description in inv.assumptions.items():
        scope = "" if identifier in linked else " *Applies to every rule.*"
        out.append(f"- {_anchor(_assumption_anchor(inv.id, identifier))}**{identifier}** — {description}{scope}")
    out.append("")
    rows = []
    for rule in inv.rules:
        evidence = [c for c in checks if c.rule == rule.id]
        dependencies = sorted({c.reason_id for c in evidence if c.reason_id in inv.assumptions})
        rows.append((
            _anchor(_rule_anchor(rule.id)) + rule.id, type(rule).__name__, rule.text,
            static_verdict_of(evidence, True, []),
            ", ".join(_link(identifier, _assumption_anchor(inv.id, identifier)) for identifier in dependencies),
        ))
    out.extend(_table(("Rule", "Type", "Check", "Verdict", "Rule-specific assumptions"), rows))


def _render_rules(out: list[str], invs: list[Invariant], verdicts: dict, findings: dict, build: Build) -> None:
    _section(out, "3-rules", "3. Rules")
    out.extend([
        "Rules describe the checks evaluated by the analyzer. The formal statements include the wider kernel "
        "properties. Structural checks inspect shared scheduler code once and apply to every relevant kfunc.", "",
    ])
    for inv in invs:
        out.extend([f"### {_short(inv)} — {inv.title}", ""])
        if inv.assumptions:
            _rules_with_assumptions(out, inv, verdicts)
        else:
            out.extend(_table(
                ("Rule", "Type", "Check"),
                ((_anchor(_rule_anchor(rule.id)) + rule.id, type(rule).__name__, rule.text) for rule in inv.rules),
            ))
        out.append("")
        if inv.id == "inv2" and build.compatible_with_recorded_vm:
            out.extend([
                "**Arm64 VM (2026-12-10).** `p7_inuse` observed refusal of nonempty destruction and "
                "`p7_gone` observed a lookup miss after removal.",
                "",
                "**x86_64 VM (2026-12-13).** All three cases passed, including `p7_reuse`: the recreated "
                "queue went from zero to one task before the move. The scheduler sources match the analyzed "
                "ones byte for byte. [Case results and run conditions]("
                + build.runtime_doc + "#inv2-p7_destroy_dsq)",
                "",
            ])
        if inv.id == "inv3" and build.compatible_with_recorded_vm and any(
            r.id == "3.4" and isinstance(r, Runtime) for r in inv.rules
        ):
            out.extend([
                "**Recorded VM test for " + _rule_link("3.4") + " (2026-12-10)** — `p7_select_cpu_affinity` observed "
                "96,691 idle returns from the selectors tested in `ops.select_cpu()`, with zero "
                "outside `p->cpus_ptr`. [Runtime conditions and sample](" + build.runtime_doc
                + "#rule-34-p7_select_cpu_affinity)",
                "",
            ])
        _structural_evidence(out, verdicts, inv, findings)


def _structural_evidence(out: list[str], verdicts: dict, inv: Invariant, findings: dict) -> None:
    shared = [
        check for (_, inv_id), verdict in verdicts.items() if inv_id == inv.id
        for check in verdict.checks if check.origin_kind == "structural"
    ]
    if not shared:
        return
    out.extend([
        _anchor("structural-" + inv.id), f"#### Shared {_short(inv)} evidence", "",
    ])
    rows = []
    linked = set()
    for observations in group(shared):
        check = observations[0]
        finding = findings.get(_finding_key(inv.id, check))
        if finding:
            if finding.id not in linked:
                linked.add(finding.id)
                rows.append((_rule_link(check.rule), check.status, "", "", "", "",
                             _link(f"{finding.id} · {finding.title}", finding.target)))
            continue
        rows.append((
            _rule_link(check.rule), check.status, _cell_code_site(observations),
            _requirements(check, alternatives=False), _locks(check),
            " · ".join(text for text in (
                "Source review" if check.witness_kind == "source-review" else "",
                _markdown_context(check), _path(check),
            ) if text), _rule_what(check),
        ))
    out.extend(_compact_table(("Rule", "Status", "Location", "Required", "Held", "Witness", "Evidence"), rows))
    out.append("")


def _evidence_context(check: Check) -> tuple[str, str]:
    """(execution context, deferred consumer) of one observation."""
    ctx = "" if check.ctx == f"via:{check.consumer}" else check.ctx
    return ctx, check.consumer


def _evidence_rows(checks: list[Check], invariant: str, findings: dict, lock_alternatives: set):
    """One row per claim and site. Contexts with the same held locks share a line.

    Witness chains and inferred entry locks stay in the findings and in `check --full`.
    """
    rows = {}
    for observations in group(checks):
        check = observations[0]
        finding = findings.get(_finding_key(invariant, check))
        key = (
            check.rule, check.status, check.requirements, check.what, check.justification,
            tuple((c.where, c.site) for c in observations), finding.id if finding else "", check.reason_id,
            check.flags,
        )
        _, _, pairs = rows.setdefault(key, (observations, finding, {}))
        pairs.setdefault(_locks(check), set()).add(_evidence_context(check))
    for observations, finding, pairs in rows.values():
        check = observations[0]
        if finding:
            evidence = _link(f"{finding.id} · {finding.title}", finding.target)
        else:
            evidence = _rule_what(check) + (f". {check.justification}" if check.justification else "")
        requirements = _requirements(check, alternatives=(invariant, check.rule) in lock_alternatives)
        if requirements:
            evidence += f"<br>Required {requirements}"
        flags = ", ".join(_code(f"{key}={value}") for key, value in check.flags)
        contexts = []
        for held, names in pairs.items():
            direct = sorted({ctx for ctx, consumer in names if ctx and not consumer})
            nested = sorted({f"{ctx} via {consumer}" for ctx, consumer in names if ctx and consumer})
            consumers = sorted({consumer for ctx, consumer in names if consumer and not ctx})
            where = direct + nested + (["deferred via " + ", ".join(consumers)] if consumers else [])
            chunks = [", ".join(where), flags, f"held {held}" if held else ""]
            if text := " · ".join(chunk for chunk in chunks if chunk):
                contexts.append(text)
        yield _rule_link(check.rule), check.status, "<br>".join(contexts), _cell_code_site(observations), evidence


def _render_evidence(out: list[str], invs: list[Invariant], verdicts: dict, names: list[str], findings: dict) -> None:
    _section(out, "4-evidence-by-kfunc", "4. Evidence by kfunc")
    out.extend([
        "Call chains are representative witnesses. Lock names denote classes unless a rule checks object identity.", "",
    ])
    lock_alternatives = _lock_alternatives(invs)
    for name in names:
        results = [verdicts[name, inv.id] for inv in invs]
        if all(not _displays(v) for v in results):
            continue
        out.extend([
            _anchor(_kfunc_anchor(name)), f"### {_code(name)}", "",
            " · ".join(f"{_short(inv)} {_verdict_text(v)}" if v.static_status == "N/A" and not v.runtime
                       else f"**{_short(inv)} {_verdict_text(v)}**" for inv, v in zip(invs, results)), "",
        ])
        consumers = sorted({edge.consumer for result in results for edge in result.consumer_edges})
        if consumers:
            out.extend(["**Deferred paths** — " + ", ".join(_code(c) for c in consumers), ""])
        rows = []
        for inv, verdict in zip(invs, results):
            by_status = {}
            detail = []
            for check in verdict.checks:
                if (check.origin_kind == "structural" and not check.kfunc_specific
                        and not (check.status == "INCOMPLETE" and check.reason_id)):
                    by_status.setdefault(check.status, set()).add(check.rule)
                else:
                    detail.append(check)
            rows.extend(_evidence_rows(detail, inv.id, findings, lock_alternatives))
            for status, rules in sorted(by_status.items(), key=lambda item: STATUS_ORDER.get(item[0], 99)):
                rows.append((
                    ", ".join(_rule_link(rule) for rule in sorted(rules, key=_rule_order)),
                    status, "Shared", "", _link(f"{_short(inv)} structural evidence", "structural-" + inv.id),
                ))
            for rule in verdict.runtime:
                rows.append((_rule_link(rule.id), "RUNTIME", "", "", f"{rule.text} Test {_code(rule.test)}."))
        if rows:
            out.extend(_compact_table(("Rule", "Status", "Path or context", "Location", "Evidence"), rows))
            out.append("")
        out.extend([_link("Back to results", "1-results"), ""])


def markdown(invs: list[Invariant], verdicts: dict[tuple[str, str], Verdict], build: Build) -> str:
    names = sorted({name for name, _ in verdicts})
    findings = _findings(verdicts)
    assumptions = {inv.id: inv.assumptions for inv in invs}
    for finding in findings.values():
        finding.premise = finding.reason in assumptions.get(finding.invariant, {})
    out = ["# scxcheck — Invariant report", ""]
    kernel = f"Linux {build.version}{build.localversion}" if build.version else "Kernel version unknown"
    if build.commit:
        kernel += f" ({_code(build.commit[:12])})"
    settings = [kernel]
    if build.arch:
        settings.append(build.arch)
    settings.append(f"lockdep {build.lockdep}")
    if build.prove_rcu is not None:
        settings.append("PROVE_RCU enabled" if build.prove_rcu else "PROVE_RCU disabled")
    if build.sub_sched:
        settings.append("EXT_SUB_SCHED enabled")
    settings.append(f"{len(names)} kfuncs")
    out.extend([" · ".join(settings), ""])
    if build.compiler:
        out.extend([f"Preprocessed with {build.compiler}.", ""])
    if build.compatible_with_recorded_vm:
        out.extend([
            "The selected source and configuration metadata are compatible with the recorded VM build "
            "used on December 10, 2026.", "",
        ])
    out.extend([
        f"Analysis state cap {_code(f'{build.state_limit:,}')} per CFG node. Report generation requires "
        "the analysis to finish without state discarded by the cap.",
        "",
        " · ".join(_link(label, target) for label, target in (
            ("Results", "1-results"), ("Findings", "2-findings"),
            ("Rules", "3-rules"), ("Evidence by kfunc", "4-evidence-by-kfunc"),
        )),
        "", "## Formal invariants", "",
    ])
    for inv in invs:
        _render_statement(out, inv)
    _render_results(out, invs, verdicts, names)
    _render_findings(out, findings, invs, verdicts, build)
    _render_rules(out, invs, verdicts, findings, build)
    _render_evidence(out, invs, verdicts, names, findings)
    return "\n".join(out).rstrip() + "\n"
