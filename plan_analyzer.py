"""
Execution plan interpreter - SQL-IT-Tech RCA Command Center (v0.3)

Reads SQL Server showplan XML (estimated, live "actual so far", or actual)
and explains it for a junior DBA: what the plan is doing, what is risky,
and where to start. It never changes anything; suggested indexes are
review candidates, not commands.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

NS = {"p": "http://schemas.microsoft.com/sqlserver/2004/07/showplan"}
SEV_ORDER = {"HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SCAN_OPS = {"Table Scan", "Clustered Index Scan", "Index Scan"}
LOOKUP_OPS = {"Key Lookup", "RID Lookup"}


def _f(v, default=None):
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _obj_name(relop) -> str | None:
    obj = relop.find(".//p:Object", NS)
    if obj is None:
        return None
    parts = [obj.get(k, "").strip("[]") for k in ("Database", "Schema", "Table")]
    name = ".".join(p for p in parts if p)
    idx = obj.get("Index")
    return name + (f" (index {idx.strip('[]')})" if idx else "")


def _actual_rows(relop):
    """Sum ActualRows / ActualExecutions across threads, if runtime info exists."""
    rti = relop.find("p:RunTimeInformation", NS)
    if rti is None:
        return None, None
    rows = execs = 0.0
    for c in rti.findall("p:RunTimeCountersPerThread", NS):
        rows += _f(c.get("ActualRows"), 0)
        execs += _f(c.get("ActualExecutions"), 0)
    return rows, execs


def _tree(relop, stmt_cost: float, budget: list) -> dict:
    """One operator and its children, the shape SSMS draws (root on the left, data flows right to left)."""
    budget[0] -= 1
    kids = relop.findall("./*/p:RelOp", NS)
    subtree = _f(relop.get("EstimatedTotalSubtreeCost"), 0)
    own = max(subtree - sum(_f(c.get("EstimatedTotalSubtreeCost"), 0) for c in kids), 0)
    act_rows, act_execs = _actual_rows(relop)
    est_execs = _f(relop.get("EstimateRebinds"), 0) + _f(relop.get("EstimateRewinds"), 0) + 1
    op_el = next((c for c in relop if _local(c.tag) not in ("OutputList", "Warnings", "MemoryFractions",
                                                             "RunTimeInformation", "RunTimePartitionSummary",
                                                             "InternalInfo")), None)
    obj = op_el.find("./p:Object", NS) if op_el is not None else None
    obj_name = None
    if obj is not None:
        obj_name = ".".join(x for x in (obj.get("Schema", "").strip("[]"), obj.get("Table", "").strip("[]")) if x)
        if obj.get("Index"):
            obj_name += "." + obj.get("Index").strip("[]")
    warns = []
    for w in list(relop.findall("./p:Warnings", NS)) + (list(op_el.findall("./p:Warnings", NS)) if op_el is not None else []):
        for x in w:
            warns.append({"SpillToTempDb": "spilled to tempdb", "NoJoinPredicate": "no join predicate",
                          "ColumnsWithNoStatistics": "missing statistics", "PlanAffectingConvert": "implicit conversion",
                          "MemoryGrantWarning": "memory grant warning"}.get(_local(x.tag), _local(x.tag)))
    node = {"id": relop.get("NodeId"), "op": relop.get("PhysicalOp"), "logical": relop.get("LogicalOp"),
            "object": obj_name, "cost_pct": round(own / stmt_cost * 100, 1) if stmt_cost else None,
            "subtree_cost": round(subtree, 4), "est_rows": round(_f(relop.get("EstimateRows"), 0) * est_execs, 1),
            "actual_rows": act_rows, "executions": act_execs, "parallel": relop.get("Parallel") == "1",
            "warnings": sorted(set(warns)), "children": []}
    for c in kids:
        if budget[0] <= 0:
            node["truncated"] = True
            break
        node["children"].append(_tree(c, stmt_cost, budget))
    return node


def plan_tree(plan_xml: str, max_nodes: int = 400) -> list[dict]:
    """Every statement in the plan with its operator tree, for the graphical plan viewer."""
    try:
        root = ET.fromstring(plan_xml)
    except ET.ParseError:
        return []
    out, budget = [], [max_nodes]
    for st in root.findall(".//p:StmtSimple", NS):
        qp = st.find("p:QueryPlan", NS)
        top = qp.find("p:RelOp", NS) if qp is not None else None
        if top is None or budget[0] <= 0:
            continue
        cost = _f(st.get("StatementSubTreeCost"), 0)
        out.append({"statement": (st.get("StatementText") or "").strip()[:1500], "cost": round(cost, 4),
                    "type": st.get("StatementType"), "root": _tree(top, cost, budget)})
    total = sum(x["cost"] for x in out) or 1
    for x in out:
        x["batch_pct"] = round(x["cost"] / total * 100, 1)
    return out


def analyze(plan_xml: str, source: str = "plan") -> dict:
    """Return a junior-DBA friendly interpretation of one showplan document."""
    try:
        root = ET.fromstring(plan_xml)
    except ET.ParseError as exc:
        return {"ok": False, "error": f"Plan XML could not be parsed: {exc}"}

    findings: list[dict] = []

    def add(sev, kind, text, start):
        findings.append({"severity": sev, "type": kind, "text": text, "start_here": start})

    stmts = root.findall(".//p:StmtSimple", NS)
    stmt = max(stmts, key=lambda s: _f(s.get("StatementSubTreeCost"), 0)) if stmts else None
    qp = stmt.find("p:QueryPlan", NS) if stmt is not None else None
    if qp is None:
        qp = root.find(".//p:QueryPlan", NS)
    if qp is None:
        return {"ok": False, "error": "No QueryPlan element found in the XML."}

    has_actuals = root.find(".//p:RunTimeCountersPerThread", NS) is not None
    stmt_cost = _f(stmt.get("StatementSubTreeCost"), 0) if stmt is not None else 0
    summary = {
        "source": source,
        "statement": (stmt.get("StatementText") or "").strip() if stmt is not None else None,
        "statement_cost": stmt_cost,
        "estimated_rows": _f(stmt.get("StatementEstRows")) if stmt is not None else None,
        "optimization_level": stmt.get("StatementOptmLevel") if stmt is not None else None,
        "early_abort": stmt.get("StatementOptmEarlyAbortReason") if stmt is not None else None,
        "ce_version": stmt.get("CardinalityEstimationModelVersion") if stmt is not None else None,
        "dop": qp.get("DegreeOfParallelism"),
        "non_parallel_reason": qp.get("NonParallelPlanReason"),
        "compile_ms": _f(qp.get("CompileTime")),
        "has_actuals": has_actuals,
        "plan_type": "actual / live runtime counters" if has_actuals else "estimated (no runtime counters)",
    }

    # ---- statement-level signals --------------------------------------
    if summary["early_abort"] == "TimeOut":
        add("MEDIUM", "OPTIMIZER_TIMEOUT",
            "The optimizer stopped early (TimeOut), so this plan may not be the best one it could find.",
            "Simplify the query (fewer joins/views, break into steps) before adding indexes or hints.")
    if summary["non_parallel_reason"]:
        add("INFO", "SERIAL_PLAN", f"The plan could not go parallel: {summary['non_parallel_reason']}.",
            "Only matters for large queries; scalar UDFs and some functions force serial plans.")

    mg = qp.find("p:MemoryGrantInfo", NS)
    if mg is not None:
        req, granted, used = (_f(mg.get(k)) for k in ("RequestedMemory", "GrantedMemory", "MaxUsedMemory"))
        summary["memory_grant_kb"] = {"requested": req, "granted": granted, "max_used": used}
        if granted and used is not None and granted >= 102400 and used < granted * 0.1:
            add("MEDIUM", "MEMORY_OVERGRANT",
                f"The query was granted {granted/1024:,.0f} MB of memory but used only {used/1024:,.0f} MB.",
                "Over-grants starve other queries (RESOURCE_SEMAPHORE). Check row estimates on sorts/hashes.")
    for w in qp.findall(".//p:MemoryGrantWarning", NS):
        add("MEDIUM", "MEMORY_GRANT_WARNING",
            f"Memory grant warning: {w.get('GrantWarningKind')} (requested {w.get('RequestedMemory')} KB, "
            f"granted {w.get('GrantedMemory')} KB, used {w.get('MaxUsedMemory')} KB).",
            "Compare estimated vs actual rows feeding the sort/hash operators.")

    # ---- parameters (sniffing) ----------------------------------------
    params = []
    pl = qp.find("p:ParameterList", NS)
    if pl is not None:
        for c in pl.findall("p:ColumnReference", NS):
            comp, rt = c.get("ParameterCompiledValue"), c.get("ParameterRuntimeValue")
            params.append({"name": c.get("Column"), "type": c.get("ParameterDataType"),
                           "compiled": comp, "runtime": rt,
                           "differs": comp is not None and rt is not None and comp != rt})
    diff = [p["name"] for p in params if p["differs"]]
    if diff:
        add("HIGH", "PARAMETER_SNIFFING_SIGNAL",
            f"The plan was compiled for different parameter values than this run used ({', '.join(diff)}).",
            "If row counts differ a lot between those values, this is parameter sniffing. Compare plans in "
            "Query Store before using OPTION(RECOMPILE), OPTIMIZE FOR or plan forcing.")

    # ---- warnings anywhere in the plan --------------------------------
    for w in root.iter():
        tag = _local(w.tag)
        if tag == "SpillToTempDb":
            add("HIGH", "TEMPDB_SPILL",
                f"An operator spilled to tempdb (spill level {w.get('SpillLevel')}, {w.get('SpilledThreadCount') or '?'} thread(s)).",
                "The memory grant was too small for the real row count: fix the estimate (statistics, predicates) "
                "before adding server memory.")
        elif tag == "PlanAffectingConvert":
            add("MEDIUM", "IMPLICIT_CONVERSION",
                f"Implicit conversion affects the plan ({w.get('ConvertIssue')}): {w.get('Expression')}.",
                "Match parameter and column data types (e.g. nvarchar vs varchar) so SQL Server can seek.")
        elif tag == "NoJoinPredicate":
            add("HIGH", "NO_JOIN_PREDICATE", "A join has no join predicate (possible accidental cross join).",
                "Check the JOIN/ON clauses of the query.")
        elif tag == "ColumnsWithNoStatistics":
            cols = [c.get("Column") for c in w.findall("p:ColumnReference", NS)]
            add("MEDIUM", "MISSING_STATISTICS", f"Columns without statistics: {', '.join(filter(None, cols))}.",
                "Check AUTO_CREATE_STATISTICS on the database.")
        elif tag == "UnmatchedIndexes":
            add("LOW", "UNMATCHED_INDEX", "A filtered index could not be used because of parameterization.",
                "Consider literals or OPTION(RECOMPILE) only if that index matters.")
        elif tag == "Wait" and w.get("WaitType"):
            pass  # surfaced in summary below

    waits = [{"type": w.get("WaitType"), "ms": _f(w.get("WaitTimeMs")), "count": _f(w.get("WaitCount"))}
             for w in root.findall(".//p:WaitStats/p:Wait", NS)]
    if waits:
        summary["top_waits"] = sorted(waits, key=lambda x: -(x["ms"] or 0))[:5]

    # ---- operators ----------------------------------------------------
    ops = []
    mismatches: dict = {}
    for relop in qp.iter(f"{{{NS['p']}}}RelOp"):
        node = relop.get("NodeId")
        phys = relop.get("PhysicalOp")
        est_rows = _f(relop.get("EstimateRows"), 0)
        est_execs = _f(relop.get("EstimateRebinds"), 0) + _f(relop.get("EstimateRewinds"), 0) + 1
        subtree = _f(relop.get("EstimatedTotalSubtreeCost"), 0)
        child_cost = sum(_f(c.get("EstimatedTotalSubtreeCost"), 0)
                         for c in relop.findall("./*/p:RelOp", NS))
        own_cost = max(subtree - child_cost, 0)
        act_rows, act_execs = _actual_rows(relop)
        obj = _obj_name(relop)
        table_card = _f(relop.get("TableCardinality"))
        op = {"node": node, "op": phys, "logical": relop.get("LogicalOp"), "object": obj,
              "est_rows": est_rows, "est_executions": est_execs, "actual_rows": act_rows,
              "actual_executions": act_execs, "cost_pct": round(own_cost / stmt_cost * 100, 1) if stmt_cost else None,
              "parallel": relop.get("Parallel") == "1"}
        ops.append(op)

        if phys in LOOKUP_OPS:
            n = act_execs if act_execs else est_execs
            sev = "HIGH" if (n or 0) >= 10000 else "MEDIUM"
            add(sev, "KEY_LOOKUP",
                f"{phys} on {obj or 'a table'} (node {node}) runs about {n:,.0f} time(s): each row fetches missing columns "
                f"from the base table.", "Add the looked-up columns as INCLUDE columns to the seek index, if that "
                "index is used often enough to justify it.")
        if phys in SCAN_OPS:
            rows_read = act_rows if act_rows is not None else est_rows
            if (table_card or 0) >= 100000 or (rows_read or 0) >= 100000:
                has_pred = relop.find(".//p:Predicate", NS) is not None
                add("MEDIUM", "LARGE_SCAN",
                    f"{phys} on {obj or 'a table'} (node {node}) reads ~{(table_card or rows_read or 0):,.0f} rows"
                    + (" and filters them with a residual predicate." if has_pred else "."),
                    "If the query needs few rows, a seek index on the WHERE/JOIN columns may help. If it needs most "
                    "rows, the scan is correct.")
        if act_rows is not None and est_rows:
            est_total = est_rows * (act_execs or 1)
            ratio = (act_rows + 1) / (est_total + 1)
            if (ratio >= 10 or ratio <= 0.1) and max(act_rows, est_total) >= 1000:
                mismatches[node] = (relop, phys, obj, est_total, act_rows, ratio)
        if phys == "Sort" and (op["cost_pct"] or 0) >= 30:
            add("LOW", "EXPENSIVE_SORT", f"Sort (node {node}) is {op['cost_pct']}% of the plan cost.",
                "An index that already returns rows in the ORDER BY / GROUP BY order can remove the sort.")

    # Report only where a bad estimate ORIGINATES; parents just inherit it.
    for node, (relop, phys, obj, est_total, act_rows, ratio) in mismatches.items():
        below = [d.get("NodeId") for d in relop.iter(f"{{{NS['p']}}}RelOp") if d is not relop]
        if any(b in mismatches for b in below):
            continue
        inherited = sum(1 for n, m in mismatches.items() if n != node and relop in list(m[0].iter()))
        add("HIGH" if ratio >= 100 or ratio <= 0.01 else "MEDIUM", "CARDINALITY_MISMATCH",
            f"{phys} (node {node}) on {obj or 'an intermediate result'} estimated {est_total:,.0f} rows but produced "
            f"{act_rows:,.0f} ({ratio:,.1f}x)" + (f"; the bad estimate carries up through {inherited} parent operator(s)."
                                                 if inherited else "."),
            "This is where the estimate goes wrong: update statistics on the tables involved and check for sniffed "
            "parameters, implicit conversions or functions on columns in the predicate.")

    # ---- missing index suggestions ------------------------------------
    missing = []
    for g in root.findall(".//p:MissingIndexGroup", NS):
        impact = _f(g.get("Impact"))
        for mi in g.findall("p:MissingIndex", NS):
            cols = {"EQUALITY": [], "INEQUALITY": [], "INCLUDE": []}
            for cg in mi.findall("p:ColumnGroup", NS):
                cols.setdefault(cg.get("Usage"), []).extend(
                    c.get("Name") for c in cg.findall("p:Column", NS))
            table = ".".join(x for x in (mi.get("Database"), mi.get("Schema"), mi.get("Table")) if x)
            key = cols["EQUALITY"] + cols["INEQUALITY"]
            ddl = (f"CREATE NONCLUSTERED INDEX [IX_review_me] ON {table} ({', '.join(key)})"
                   + (f" INCLUDE ({', '.join(cols['INCLUDE'])})" if cols["INCLUDE"] else "") + ";")
            missing.append({"table": table, "impact": impact, "equality": cols["EQUALITY"],
                            "inequality": cols["INEQUALITY"], "include": cols["INCLUDE"], "ddl_to_review": ddl})
    if missing:
        top = max(missing, key=lambda m: m["impact"] or 0)
        add("MEDIUM", "MISSING_INDEX",
            f"The optimizer suggests an index on {top['table']} (estimated impact {top['impact'] or 0:.0f}%).",
            "Treat it as a hint, not an order: check existing indexes for overlap, write cost and how often the "
            "query runs before creating it.")

    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    top_ops = sorted((o for o in ops if o["cost_pct"] is not None), key=lambda o: -o["cost_pct"])[:8]

    # one-paragraph plain-English read
    parts = []
    if top_ops:
        t = top_ops[0]
        parts.append(f"Most of the estimated cost ({t['cost_pct']}%) is in {t['op']}"
                     + (f" on {t['object']}" if t["object"] else "") + f" (node {t['node']}).")
    highs = [f for f in findings if f["severity"] == "HIGH"]
    if highs:
        kinds = list(dict.fromkeys(f["type"].replace("_", " ").lower() for f in highs))
        parts.append("Biggest risks: " + "; ".join(kinds) + ".")
    if not findings:
        parts.append("No warnings, spills, lookups or estimate problems were found in this plan.")
    if not has_actuals:
        parts.append("This is an estimated plan, so row-count accuracy cannot be judged.")

    return {"ok": True, "summary": summary, "plain_english": " ".join(parts), "findings": findings,
            "top_operators": top_ops, "parameters": params, "missing_indexes": missing,
            "operator_count": len(ops), "tree": plan_tree(plan_xml)}
