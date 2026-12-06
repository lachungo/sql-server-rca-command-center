"""
SQL-IT-Tech RCA Command Center - "Ask in plain English" (v0.5)

Turns a question a person types ("why was the app slow yesterday at 3pm?",
"who is blocking right now?", "any deadlocks in the last 2 hours?") into the
matching READ-ONLY checks, and answers in plain English.

Deterministic built-in rules: no AI model, no API key, nothing leaves the server.
The same question over the same data always gives the same answer, and every
answer says how the question was read and which checks ran.

Times people type are read as the server's local time, unless they say UTC
(or paste a timestamp from the incident lab, which prints UTC).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import blockwatch
import domains
import scope
import sessions as sessions_mod
import instances
import live_health
import repository

ENGINE = "Built-in rules (no AI model, nothing leaves the server)"

MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"])}
WEEKDAYS = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"]
WORD_NUM = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
            "eight": 8, "nine": 9, "ten": 10, "twelve": 12, "fifteen": 15, "twenty": 20, "thirty": 30,
            "forty": 40, "forty-five": 45, "sixty": 60, "few": 3, "couple": 2, "couple of": 2}

# Parts of a day, local time: (start hour, end hour); end 24 = midnight.
PARTS = {"this morning": (6, 12), "morning": (6, 12), "this afternoon": (12, 18), "afternoon": (12, 18),
         "this evening": (18, 24), "evening": (18, 24), "tonight": (18, 24), "lunch": (11, 14),
         "lunchtime": (11, 14), "overnight": (-6, 6), "last night": (-6, 6)}

EXAMPLES = [
    "Why is the app slow right now?",
    "Why was the app slow yesterday at 3pm?",
    "Who is blocking?",
    "What happened between 2pm and 2:30pm today?",
    "Any deadlocks in the last 6 hours?",
    "Is there parameter sniffing in BlockingLab?",
    "Is tempdb OK?",
    "How is the transaction log?",
    "Show me the plan for session 88",
    "What is session 60 doing?",
    "Top waits",
    "Any incidents today?",
]


# ====================================================================== time windows
def _now_local() -> datetime:
    return datetime.now().replace(microsecond=0)


def _to_utc(local_naive: datetime, is_utc: bool) -> datetime:
    if is_utc:
        return local_naive.replace(tzinfo=timezone.utc)
    return local_naive.astimezone(timezone.utc)      # naive = this machine's local time (DST aware)


def _fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _fmt_local(dt: datetime) -> str:
    loc = dt.astimezone()
    return loc.strftime("%a %b %d, %I:%M %p").replace(" 0", " ")


def _normalize(text: str) -> str:
    t = " " + (text or "").lower().strip() + " "
    t = t.replace("\u2013", "-").replace("\u2014", "-").replace("\u2192", " to ").replace("->", " to ")
    t = re.sub(r"\ba\.?m\.?(?=\W)", "am", t)
    t = re.sub(r"\bp\.?m\.?(?=\W)", "pm", t)
    t = re.sub(r"\bnoon\b", "12pm", t)
    t = re.sub(r"\bmidnight\b", "12am", t)
    t = re.sub(r"\b(\d+)(st|nd|rd|th)\b", r"\1", t)
    t = re.sub(r"\s+", " ", t)
    return t


DATE_PATTERNS = [
    # 2026-12-05 (optionally with a time, as the incident lab prints)
    (re.compile(r"\b(20\d\d)-(\d{1,2})-(\d{1,2})"), "iso"),
    # 12/5 or 12/5/2026
    (re.compile(r"\b(\d{1,2})/(\d{1,2})(?:/(\d{2,4}))?\b"), "us"),
    # dec 5 / december 5 / dec 5 2026
    (re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? (\d{1,2})(?:,? (20\d\d))?\b"), "mon_d"),
    # 5 dec / 5 december
    (re.compile(r"\b(\d{1,2}) (jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*(?: (20\d\d))?\b"), "d_mon"),
]

TIME_RE = re.compile(
    r"(?P<pre>\b(?:at|around|about|from|between|since|after|before|until|till|to|and|by|-)\s*)?"
    r"(?<![\d:/])(?P<h>\d{1,2})(?::(?P<m>\d{2}))?(?::\d{2})?\s*(?P<ap>am|pm)?(?![\d/])")


def _find_date(t: str, now: datetime):
    """Return (date, label, span_start, span_end) and the text with the date removed."""
    for rx, kind in DATE_PATTERNS:
        m = rx.search(t)
        if not m:
            continue
        try:
            if kind == "iso":
                d = datetime(int(m[1]), int(m[2]), int(m[3]))
            elif kind == "us":
                y = int(m[3]) if m[3] else now.year
                y = y + 2000 if y < 100 else y
                d = datetime(y, int(m[1]), int(m[2]))
                if not m[3] and d > now:
                    d = d.replace(year=y - 1)
            elif kind == "mon_d":
                y = int(m[3]) if m[3] else now.year
                d = datetime(y, MONTHS[m[1]], int(m[2]))
                if not m[3] and d > now:
                    d = d.replace(year=y - 1)
            else:
                y = int(m[3]) if m[3] else now.year
                d = datetime(y, MONTHS[m[2]], int(m[1]))
                if not m[3] and d > now:
                    d = d.replace(year=y - 1)
        except ValueError:
            continue
        return d, d.strftime("%a %b %d").replace(" 0", " "), rx.sub(" ", t)
    today = now.replace(hour=0, minute=0, second=0)
    if re.search(r"\b(last night|overnight)\b", t):
        return today, "last night", t
    if re.search(r"\byesterday\b", t):
        return today - timedelta(days=1), "yesterday", re.sub(r"\byesterday\b", " ", t)
    if re.search(r"\btoday\b|\bthis (morning|afternoon|evening)\b|\btonight\b", t):
        return today, "today", re.sub(r"\btoday\b", " ", t)
    m = re.search(r"\b(?:last |on |this past )?(" + "|".join(WEEKDAYS) + r")\b", t)
    if m:
        back = (now.weekday() - WEEKDAYS.index(m[1])) % 7 or 7
        if back == 7 and not m[0].startswith("last") and now.weekday() == WEEKDAYS.index(m[1]):
            back = 0
        d = today - timedelta(days=back)
        return d, d.strftime("%A %b %d").replace(" 0", " "), t[:m.start()] + " " + t[m.end():]
    return None, None, t


def _times(t: str) -> list[dict]:
    out = []
    for m in TIME_RE.finditer(t):
        h, mi, ap, pre = int(m["h"]), int(m["m"] or 0), m["ap"], (m["pre"] or "").strip()
        tail = t[m.end():m.end() + 12]
        if not (m["m"] or ap or pre) and not re.match(r"\s*(to|-|until|till|and)\s*\d", tail):
            continue                       # a bare number with no clue is not a time ("session 60")
        if not (m["m"] or ap) and re.match(r"\s*(min|minute|hour|hr|sec|second|session|spid|day|blocked|%|x\b|plan)", tail):
            continue
        if not (m["m"] or ap) and pre in ("and", "to", "-", "by") and not out:
            continue                       # "top 10", "and 5" with no earlier time
        if h > 23 or mi > 59 or (ap and h > 12):
            continue
        before = t[max(0, m.start() - 9):m.start()]
        if re.search(r"(session|spid|top|last|past|first|plan|id|query)\s*$", before):
            continue
        out.append({"h": h, "m": mi, "ap": ap, "pre": pre, "explicit24": h > 12 or h == 0})
    return out


def _resolve_hour(tm: dict, other: dict | None, day: datetime | None, now: datetime) -> int:
    h, ap = tm["h"], tm["ap"] or (other or {}).get("ap")
    if tm["explicit24"] and not tm["ap"]:
        return h
    if ap == "am":
        return 0 if h == 12 else h
    if ap == "pm":
        return h if h == 12 else h + 12
    # No am/pm anywhere: pick the reading that makes sense.
    if day is None or day.date() == now.date():
        pm = h if h == 12 else h + 12
        return pm if pm <= now.hour else (0 if h == 12 else h)
    return h + 12 if 1 <= h <= 6 else h          # past days: business-hours reading


def parse_window(text: str, now: datetime | None = None) -> dict | None:
    """Plain-English time window → UTC begin/end. Returns None when the text names no time."""
    now = now or _now_local()
    t = _normalize(text)
    is_utc = bool(re.search(r"\butc\b|\bgmt\b|\dz\b", t))
    live_words = bool(re.search(r"\b(right now|now|currently|at the moment|this minute)\b", t))

    # 0. two full timestamps pasted from the console or the incident lab (these are UTC)
    full = re.findall(r"\b(20\d\d-\d{2}-\d{2})[ t](\d{2}:\d{2}(?::\d{2})?)", t)
    if len(full) >= 2:
        a, b = (datetime.fromisoformat(f"{d} {h}") for d, h in full[:2])
        if b > a:
            local_given = bool(re.search(r"\blocal\b", t))
            return _window(a, b, "the pasted window" + ("" if local_given else " (read as UTC, as the console shows it)"),
                           not local_given, "range")

    # 1. relative windows: last 20 minutes, past 2 hours, last hour, half an hour ago
    m = re.search(r"\b(?:last|past|previous|in the last|in the past|over the last)\s+"
                  r"(\d+(?:\.\d+)?|a|an|one|two|three|four|five|six|seven|eight|nine|ten|twelve|fifteen|twenty|thirty|"
                  r"forty|sixty|few|couple(?: of)?)?\s*(minutes?|mins?|hours?|hrs?|days?|24h)\b", t)
    if not m:
        m2 = re.search(r"\bhalf an hour\b", t)
        if m2:
            return _window(now - timedelta(minutes=30), now, "the last 30 minutes", False, "relative")
    if m:
        n = m[1] or "1"
        n = float(WORD_NUM.get(n, n)) if not n.replace(".", "").isdigit() else float(n)
        unit = m[2]
        if unit == "24h":
            n, unit = 24, "hours"
        delta = timedelta(minutes=n) if unit.startswith("min") else timedelta(days=n) if unit.startswith("day") else timedelta(hours=n)
        unit_word = "minute" if unit.startswith("min") else "day" if unit.startswith("day") else "hour"
        label = (f"the last {unit_word}" if n == 1 else
                 f"the last {int(n) if n == int(n) else n} {unit_word}s")
        return _window(now - delta, now, label, False, "relative")

    m = re.search(r"\b(\d+|a|an|one|two|three|five|ten|fifteen|twenty|thirty)\s*(minutes?|mins?|hours?|hrs?)\s+ago\b", t)
    if m:
        n = float(WORD_NUM.get(m[1], m[1]) if not m[1].isdigit() else m[1])
        delta = timedelta(minutes=n) if m[2].startswith("min") else timedelta(hours=n)
        mid = now - delta
        return _window(mid - timedelta(minutes=15), min(now, mid + timedelta(minutes=15)),
                       f"around {_fmt_local(mid.astimezone())}", False, "point")

    # 2. a day, then times inside it
    day, day_label, rest = _find_date(t, now)
    times = _times(rest)
    part = next((p for p in PARTS if re.search(r"\b" + p + r"\b", rest)), None)

    def hm(dt):
        return dt.strftime("%H:%M") + " UTC" if is_utc else _hm(dt)

    def at(d: datetime | None, tm: dict, other=None) -> datetime:
        base = d or now.replace(hour=0, minute=0, second=0)
        return base.replace(hour=_resolve_hour(tm, other, d, now), minute=tm["m"], second=0)

    if len(times) >= 2:
        a, b = times[0], times[1]
        start, end = at(day, a, b), at(day, b, a)
        if end <= start:
            end += timedelta(hours=12) if (end + timedelta(hours=12)) > start and not b["ap"] else timedelta(days=1)
        if day is None and start > now and not is_utc:
            start, end = start - timedelta(days=1), end - timedelta(days=1)
        return _window(start, end, f"{day_label + ' ' if day_label else ''}{hm(start)} to {hm(end)}", is_utc, "range")

    if len(times) == 1:
        tm = times[0]
        point = at(day, tm)
        if day is None and point > now and not is_utc:
            point -= timedelta(days=1)
        lbl = f"{day_label + ' ' if day_label else ''}{hm(point)}"
        if tm["pre"] in ("since", "after", "from"):
            end = now if (day is None or day.date() == now.date()) and point <= now else point + timedelta(hours=1)
            return _window(point, end, f"from {lbl} to {'now' if end == now else hm(end)}", is_utc, "range")
        if tm["pre"] in ("before", "until", "till", "by"):
            return _window(point - timedelta(hours=1), point, f"the hour before {lbl}", is_utc, "range")
        return _window(point - timedelta(minutes=15), point + timedelta(minutes=15), f"around {lbl} (15 minutes either side)", is_utc, "point")

    if day is not None or part:
        base = day or now.replace(hour=0, minute=0, second=0)
        if part:
            h0, h1 = PARTS[part]
            if part in ("last night", "overnight"):
                start, end = base + timedelta(hours=h0), base + timedelta(hours=h1)
                if day is not None and day_label not in ("last night",):
                    start, end = start + timedelta(days=1), end + timedelta(days=1)
            else:
                start, end = base + timedelta(hours=h0), base + timedelta(hours=h1)
            if end > now:
                end = now
            lbl = part if day_label in (None, "today", part) else f"{day_label} {part.replace('this ', '')}"
            return _window(start, end, lbl, is_utc, "day")
        end = min(base + timedelta(days=1), now)
        return _window(base, end, f"{day_label} (whole day{' so far' if end == now else ''})", is_utc, "day")

    if live_words:
        return None
    return None


def _hm(dt: datetime) -> str:
    return dt.strftime("%I:%M %p").lstrip("0")


def _window(start: datetime, end: datetime, label: str, is_utc: bool, kind: str) -> dict:
    su, eu = _to_utc(start, is_utc), _to_utc(end, is_utc)
    return {"begin_utc": _fmt_utc(su), "end_utc": _fmt_utc(eu), "begin_local": _fmt_local(su),
            "end_local": _fmt_local(eu), "label": label, "typed_as_utc": is_utc, "kind": kind,
            "minutes": round((eu - su).total_seconds() / 60)}


def when(text: str) -> dict:
    """Used by the Incident analysis page: plain-English window only."""
    w = parse_window(text)
    if not w:
        raise ValueError("I could not find a time in that. Try 'yesterday 3pm to 3:30pm', 'last 45 minutes' "
                         "or 'today around 2pm'.")
    return w


# ====================================================================== intent
UNSAFE = re.compile(r"\b(kill|terminate|force (?:the |this |that )?plan|unforce|create (?:an |the )?index|drop |shrink|"
                    r"restart|reboot|truncate|rebuild|reorgani[sz]e|fail ?over|update stat|clear (?:the )?(?:plan )?cache|"
                    r"freeproccache|dbcc free|alter |set maxdop|change (?:the )?(?:setting|config))")

TOPICS = [
    ("help", r"^\s*(help|\?|what can (you|i) (do|ask)|examples?|how does this work)\s*\??\s*$"),
    ("instances", r"\b(instances?|which servers|list (the )?servers|registered servers|what servers)\b"),
    ("deadlocks", r"dead ?locks?|\b1205\b"),
    ("sniffing", r"sniff|parameter|query store|regress|plan (change|flip|switch)|plans? changed|top quer|worst quer|"
                 r"most expensive|slowest quer|heaviest|expensive quer"),
    ("plan", r"\b(plan|showplan|execution plan)\b"),
    ("blocking", r"who blocks|block|\blocks?\b|locking|stuck|\bhung\b|\bhang|frozen|freez|waiting on|head blocker"),
    ("long", r"long.?running|running long|taking (so |too )?long|still running|what.?s running|running now|"
             r"active quer|currently running|running quer"),
    ("dom_cpu", r"\bcpu\b|processor|scheduler|parallelism|maxdop|cxpacket"),
    ("dom_io", r"\bi/?o\b|storage|\bdisks?\b|latency|read speed|\bsan\b"),
    ("dom_memory", r"\bmemory\b|\bram\b|page life|\bple\b|memory grant|resource_semaphore"),
    ("dom_tempdb", r"tempdb|temp db|version store|spill"),
    ("dom_log", r"transaction log|\bt-?logs?\b|\blogs?\b(?! ?in\b)|\bvlfs?\b|writelog|log is full"),
    ("dom_connectivity", r"connectivity|connections?\b|\bnetwork|async_network|logins? per|threadpool|worker threads?"),
    ("waits", r"\bwaits?\b|wait stat|wait type|bottleneck|pageiolatch|cxpacket|writelog|lck_m|sos_scheduler"),
    ("incidents", r"\bincidents?\b|any (problems|issues)|what happened|anything happen"),
    ("rca", r"\bwhy\b|root cause|\brca\b|\bslow|sluggish|time ?outs?|timed out|what (went|is|'s) wrong|complain|"
            r"\bcause"),
    ("health", r"health|status|overview|how (is|are|'s) (the |it|things|sql|server|everything)|okay|\bok\b|fine|"
               r"anything wrong|check"),
]


def _topics(t: str) -> list[str]:
    return [name for name, rx in TOPICS if re.search(rx, t)]


def _session(t: str) -> int | None:
    m = re.search(r"\b(?:session|spid|sid|session id)\s*#?\s*(\d{1,5})\b", t)
    return int(m[1]) if m else None


def _instance_in(t: str, header_ref):
    try:
        items = instances.list_all()
    except Exception:
        items = []
    for i in items:
        for name in {i.get("name") or "", i.get("server") or ""}:
            n = name.lower()
            if n and len(n) > 2 and n in t:
                return instances.resolve(i["id"]) if not i.get("demo") else None, i.get("name")
            short = n.split("\\")[-1]
            if short and len(short) > 2 and re.search(r"\b" + re.escape(short) + r"\b", t):
                return instances.resolve(i["id"]) if not i.get("demo") else None, i.get("name")
    inst = instances.resolve(header_ref)
    return inst, (inst or {}).get("name") or (items[0]["name"] if items else "the configured instance")


# ====================================================================== helpers
def _fmt_sec(s) -> str:
    s = int(s or 0)
    if s < 90:
        return f"{s}s"
    if s < 5400:
        return f"{s // 60}m {s % 60:02d}s"
    return f"{s // 3600}h {(s % 3600) // 60:02d}m"


def _n(x) -> str:
    try:
        return f"{int(x):,}"
    except (TypeError, ValueError):
        return str(x)


def _reply(**kw) -> dict:
    base = {"engine": ENGINE, "severity": "INFO", "lines": [], "next": [], "checks": [], "window": None}
    base.update(kw)
    if base.get("database"):
        for n in base["next"]:
            n.setdefault("db", base["database"])
    return base


def _short(text, n=140):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n - 1] + "\u2026"


# ====================================================================== answers
def _blocking(inst, db=None) -> dict:
    s = scope.filter_snapshot(blockwatch.get_snapshot(inst), db)
    if not s["blocking_detected"]:
        where = f" in {db}" if db else ""
        return {"severity": "CLEAR", "headline": f"Nobody is blocking{where} right now.",
                "lines": [f"No session{where} is waiting on a lock held by another session."], "chains": 0}
    lines = []
    worst = "LOW"
    for c in s["chains"][:3]:
        h, d = c["head_blocker"], c["diagnosis"]
        worst = "HIGH" if c["severity"] == "HIGH" or worst == "HIGH" else ("MEDIUM" if c["severity"] == "MEDIUM" else worst)
        lines.append(f"Session {h['session_id']} ({h.get('login')} on {h.get('host')}, {h.get('program')}) is the head "
                     f"blocker: {c['sessions_blocked_total']} session(s) waiting, longest wait {_fmt_sec(c['max_wait_sec'])}.")
        if d.get("findings"):
            lines.append(d["findings"][0])
        acts = [a for a in d.get("suggested_actions", []) if not a.lower().startswith("last resort")]
        if acts:
            lines.append("What to do: " + acts[0])
    more = len(s["chains"]) - 3
    if more > 0:
        lines.append(f"{more} more chain(s) on the Who is blocking page.")
    head = s["chains"][0]["head_blocker"]["session_id"]
    return {"severity": worst, "chains": s["chain_count"],
            "headline": f"{s['sessions_blocked_total']} session(s) are blocked in {s['chain_count']} chain(s); "
                        f"session {head} is at the head.", "lines": lines}


def _long(inst, min_sec=30, db=None) -> dict:
    d = scope.filter_long(live_health.get_long_running(min_sec, inst), db)
    q = [x for x in d["queries"] if x.get("blocking_session_id") in (0, None)] or d["queries"]
    if not d["queries"]:
        return {"severity": "CLEAR", "headline": f"No query{' in ' + db if db else ''} has been running longer than {min_sec} seconds.", "lines": [], "count": 0}
    lines = []
    for x in d["queries"][:4]:
        who = f"{x.get('object_name') or 'ad hoc SQL'} in {x.get('database_name')}"
        extra = f", blocked by session {x['blocking_session_id']}" if x.get("blocking_session_id") else ""
        wait = f", waiting on {x['wait_type']}" if x.get("wait_type") else ""
        lines.append(f"Session {x['session_id']}: {who}, running {_fmt_sec(x['elapsed_sec'])}{wait}{extra}, "
                     f"{_n(x.get('logical_reads'))} logical reads.")
        if x.get("hints"):
            lines.append("  \u2192 " + x["hints"][-1])
    sev = "HIGH" if q[0]["elapsed_sec"] > 300 else "MEDIUM"
    return {"severity": sev, "count": len(d["queries"]), "top_session": q[0]["session_id"],
            "headline": f"{len(d['queries'])} query(ies) running longer than {min_sec}s; the longest is session "
                        f"{d['queries'][0]['session_id']} at {_fmt_sec(d['queries'][0]['elapsed_sec'])}.", "lines": lines}


def _waits(inst) -> dict:
    w = live_health.get_waits(10, inst)
    rows = w.get("delta") or w.get("cumulative") or []
    if not rows:
        return {"severity": "CLEAR", "headline": "No meaningful waits in the last interval.", "lines": []}
    top = rows[0]
    lines = [f"{x['wait_type']} ({x['category']}): {x['pct']}% of wait time. {x['meaning']}" for x in rows[:4]]
    lines.append("Next: " + (top.get("next") or "open Wait statistics."))
    mode = "since the last sample" if w.get("mode") == "delta" else "since SQL Server started (no recent sample yet)"
    sev = "MEDIUM" if top["pct"] >= 50 and top["domain"] else "LOW"
    return {"severity": sev, "headline": f"Top wait {mode}: {top['category']} ({top['wait_type']}, {top['pct']}%).",
            "lines": lines, "top": top}


def _deadlocks(inst, hours=24, window=None) -> dict:
    d = live_health.get_deadlocks(max(1, min(168, hours)), 50, inst)
    items = d["deadlocks"]
    if d.get("source") != "demo" and not window:
        cut = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        items = [x for x in items if str(x["timestamp_utc"])[:19] >= cut]
    if window:
        items = [x for x in items if window["begin_utc"] <= str(x["timestamp_utc"])[:19] <= window["end_utc"]]
    span = f"between {window['begin_local']} and {window['end_local']}" if window else f"in the last {hours} hour(s)"
    if not items:
        return {"severity": "CLEAR", "headline": f"No deadlocks {span}.", "lines": [], "count": 0}
    lines = []
    for x in items[:3]:
        lines.append(f"{x['timestamp_utc']} UTC: {x.get('summary')}")
        for s in x.get("story", [])[:2]:
            lines.append("  \u2192 " + s)
    return {"severity": "HIGH" if len(items) > 1 else "MEDIUM", "count": len(items),
            "headline": f"{len(items)} deadlock(s) {span}.", "lines": lines}


def _sniffing(inst, t: str, hours=24) -> dict:
    dbs = live_health.qs_databases(inst)
    named = [x for x in dbs if re.search(r"\b" + re.escape(x.lower()) + r"\b", t)]
    targets = named or dbs[:8]
    if not targets:
        return {"severity": "INFO", "headline": "No database on this instance has Query Store turned on.",
                "lines": ["Turn on Query Store (ALTER DATABASE ... SET QUERY_STORE = ON) to track plan changes."]}
    found, checked = [], []
    for db in targets:
        try:
            r = live_health.qs_top(db, hours, 25, inst)
        except Exception as exc:
            checked.append(f"{db} (could not read: {type(exc).__name__})")
            continue
        checked.append(db)
        for q in r["queries"]:
            for f in q.get("flags", []):
                if f["type"] == "PARAMETER_SNIFFING_SUSPECT":
                    found.append((db, q, f))
    if not found:
        return {"severity": "CLEAR", "headline": f"No parameter-sniffing suspects in the last {hours} hours.",
                "lines": [f"Checked Query Store in: {', '.join(checked)}."]}
    found.sort(key=lambda x: -(x[1].get("plan_ratio") or 0))
    lines = []
    for db, q, f in found[:3]:
        name = q.get("object_name") or f"query {q['query_id']}"
        lines.append(f"{db}: {name} has {q['plan_count']} plans; the worst averages {q.get('plan_ratio')}x slower "
                     f"than the best ({_n(q.get('worst_plan_ms'))} ms vs {_n(q.get('best_plan_ms'))} ms).")
    lines.append("Next: " + found[0][2].get("start_here", "compare the best and worst plans in Query Store & sniffing."))
    return {"severity": "HIGH", "count": len(found), "db": found[0][0],
            "headline": f"{len(found)} parameter-sniffing suspect(s) in the last {hours} hours.", "lines": lines}


def _plan(inst, sid: int) -> dict:
    p = live_health.get_live_plan(sid, inst)
    if p.get("found") is False or not p.get("analysis"):
        return {"severity": "INFO", "headline": f"Session {sid} has no plan to show right now.",
                "lines": [p.get("message") or "The session is not running a statement, or it has finished."]}
    a = p["analysis"]
    lines = [a.get("plain_english", "")]
    for f in a.get("findings", [])[:4]:
        lines.append(f"{f.get('severity')}: {f.get('text')}")
    sniff = [x for x in a.get("parameters", []) if x.get("differs")]
    if sniff:
        lines.append("Sniffing signal: compiled for " + ", ".join(f"{x['name']}={x['compiled']}" for x in sniff)
                     + " but running with " + ", ".join(f"{x['name']}={x['runtime']}" for x in sniff) + ".")
    sev = "HIGH" if any(f.get("severity") == "HIGH" for f in a.get("findings", [])) else "MEDIUM" if a.get("findings") else "LOW"
    return {"severity": sev, "headline": f"Session {sid}: {len(a.get('findings', []))} thing(s) to look at in its live plan.",
            "lines": lines}


def _session_info(inst, sid: int) -> dict:
    s = blockwatch.get_snapshot(inst)
    lines, sev = [], "INFO"

    def walk(n, path):
        if n["session_id"] == sid:
            return n, path
        for c in n.get("blocking", []):
            r = walk(c, path + [n["session_id"]])
            if r:
                return r
        return None

    for c in s["chains"]:
        hit = walk(c["head_blocker"], [])
        if hit:
            n, path = hit
            if not path:
                sev = c["severity"]
                lines.append(f"Session {sid} is a HEAD BLOCKER: {c['sessions_blocked_total']} session(s) wait behind it.")
                lines += c["diagnosis"].get("findings", [])[:2]
            else:
                sev = "MEDIUM"
                lines.append(f"Session {sid} is a VICTIM, blocked by session {path[-1]} (chain head: {path[0]}). "
                             f"Waiting {_fmt_sec(n.get('wait_sec'))} on {n.get('wait_type')} for "
                             f"{n.get('waiting_on_object') or n.get('wait_resource')}. It is not the cause.")
            if n.get("current_statement") or n.get("last_batch_text"):
                lines.append("Statement: " + _short(n.get("current_statement") or n.get("last_batch_text")))
            break
    lq = next((x for x in live_health.get_long_running(0, inst)["queries"] if x["session_id"] == sid), None)
    if lq:
        lines.append(f"Running {lq.get('object_name') or 'ad hoc SQL'} in {lq.get('database_name')} for "
                     f"{_fmt_sec(lq['elapsed_sec'])}, {_n(lq.get('cpu_ms'))} ms CPU, {_n(lq.get('logical_reads'))} reads"
                     + (f", waiting on {lq['wait_type']}" if lq.get("wait_type") else "") + ".")
        lines.append(f"Ask 'show me the plan for session {sid}' to read its live plan.")
    if not lines:
        return {"severity": "INFO", "headline": f"Session {sid} is not blocking, blocked or running a request right now.",
                "lines": ["It may be idle with no open transaction, or it has disconnected."]}
    return {"severity": sev, "headline": f"Session {sid}, right now:", "lines": lines}


def _rca(window: dict, inst_id, db=None) -> dict:
    a = repository.analyze_window(window["begin_utc"], window["end_utc"], inst_id, db)
    if a.get("error"):
        return {"severity": "INFO", "headline": "No collected data for that time.",
                "lines": [a.get("message", ""), "The collector stores one snapshot a minute while the console is "
                          "running; times before it started, or while the PC was off, have no evidence."]}
    v, cov = a.get("verdict") or {}, a.get("evidence_coverage") or {}
    lines = []
    if a.get("source") == "demo":
        lines.append("DEMO DATA: this is the synthetic demo incident, not a measurement from your server.")
    if not v or v.get("role") in (None, "INCONCLUSIVE") or v.get("domain") == "INCONCLUSIVE":
        head = "Inconclusive: the evidence does not point to one root cause."
        sev = "INFO"
    else:
        head = f"Most likely root cause: {v['display']} ({v['role']}, {v['confidence']} confidence)."
        sev = "HIGH" if v.get("confidence") == "HIGH" else "MEDIUM"
        lines += [f"Evidence: {e}" for e in v.get("evidence", [])[:3]]
    seq = a.get("sequence") or []
    if seq:
        groups, order = {}, []
        for s_ in seq[:6]:
            g = s_.get("group", 0)
            if g not in groups:
                groups[g] = []
                order.append(g)
            groups[g].append(s_)
        steps = []
        for g in order:
            m = groups[g]
            t = _fmt_local(datetime.strptime(m[0]['first_seen_utc'][:19], '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc))[-8:].strip()
            steps.append(" + ".join(x["label"] for x in m) + f" ({t})")
        tied = any(len(m) > 1 for m in groups.values())
        lines.append("What started first: " + " \u2192 ".join(steps)
                     + (" (domains joined with + appeared in the same collection, so their order cannot be told apart)" if tied else ""))
    for h in (a.get("head_blockers") or [])[:1]:
        lines.append(f"Head blocker: session {h['session_id']} ({h.get('login')}, {h.get('program')}), "
                     f"blocked up to {h['max_blocked']} session(s), pattern {h.get('pattern')}.")
    order = a.get("investigation_order") or []
    if order:
        lines.append("Investigate in this order: " + "; ".join(f"{i + 1}) {o}" for i, o in enumerate(order[:3])))
    lines.append(f"Evidence coverage: {cov.get('status', '?')} ({cov.get('snapshots', 0)} of "
                 f"{cov.get('expected_snapshots', '?')} collection intervals, {cov.get('coverage_pct', '?')}%).")
    imp = a.get("database_impact")
    db_involved = imp["involved"] if imp else None
    if imp:
        lines = [f"DATABASE {imp['database']}: " + imp["lines"][0]] + ["  " + x for x in imp["lines"][1:]] + \
                ["INSTANCE-WIDE (shared by every database):"] + ["  " + x for x in lines]
    return {"severity": sev, "headline": head, "lines": lines, "analysis_source": a.get("source"), "db_involved": db_involved}


def _incidents(inst_id, window=None, hours=24) -> dict:
    if window:
        start = datetime.strptime(window["begin_utc"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        hours = max(1, min(168, int((datetime.now(timezone.utc) - start).total_seconds() // 3600) + 1))
    d = repository.detect_incidents(hours, 5, inst_id)
    items = d["incidents"]
    if window:
        items = [x for x in items if x["end_utc"] >= window["begin_utc"] and x["start_utc"] <= window["end_utc"]]
    span = f"between {window['begin_local']} and {window['end_local']}" if window else f"in the last {hours} hours"
    if not items:
        return {"severity": "CLEAR", "headline": f"No incidents detected {span}.", "lines": [], "items": []}

    def loc(u):
        return _fmt_local(datetime.strptime(u[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc))
    lines = [f"{loc(x['start_utc'])} to {loc(x['end_utc'])[-8:].strip()}: {x['label']}" for x in items[:5]]
    return {"severity": "MEDIUM", "headline": f"{len(items)} incident(s) {span}.", "lines": lines, "items": items}


# ====================================================================== main entry
def ask(question: str, header_inst=None, header_db=None) -> dict:
    q = (question or "").strip()
    if not q:
        return _reply(headline="Ask a question in plain English.", lines=EXAMPLES, intent="help",
                      understood="Empty question.")
    if len(q) > 500:
        q = q[:500]
    t = _normalize(q)
    inst, inst_name = _instance_in(t, header_inst)
    inst_id = inst["id"] if inst else None
    named_db = scope.detect(q, inst)
    db = named_db or scope.norm(header_db)
    where = f"{inst_name}, database {db}" if db else inst_name
    if named_db:   # a database name must not trigger topics ("BlockingLab" is not a question about blocking)
        t = re.sub(re.escape(named_db.lower()), " ", t)
        t = re.sub(r"\b(the\s+)?(database|db)\b", " ", t)
    if not named_db:
        miss = scope.unknown_name(q, inst)
        if miss:
            sug = (f"Did you mean {' or '.join(miss['closest'])}?" if miss["closest"] else "")
            return _reply(intent="unknown_database", instance=inst_name, severity="INFO",
                          understood=f"A question about a database called {miss['name']}.",
                          headline=f"There is no database called {miss['name']} on {inst_name}. {sug}".strip(),
                          lines=[f"Databases on {inst_name}: " + ", ".join(miss["all"]),
                                 "Ask again with one of these names, or pick it in the Database box at the top."],
                          checks=["Database list (sys.databases)"],
                          next=[{"label": f"Ask about {c}", "ask": q.replace(miss["name"], c)} for c in miss["closest"][:2]])
    topics = _topics(t)
    sid = _session(t)
    window = parse_window(q)
    live = bool(re.search(r"\b(right now|now|currently|at the moment)\b", t))
    unsafe = UNSAFE.search(t)

    safety = None
    if unsafe:
        verb = unsafe[0].strip()
        what = ("kill sessions" if verb in ("kill", "terminate") else
                "force or unforce plans" if "plan" in verb and "cache" not in verb else
                "create indexes" if "index" in verb else
                "rebuild indexes or update statistics" if verb.startswith(("rebuild", "reorg", "update stat")) else
                "change server settings, restart or fail over")
        safety = (f"I don't {what}: this console is read-only by design. Below is the evidence a DBA needs "
                  "to make that call through change control.")
        if "plan" in verb and "sniffing" not in topics and sid is None:
            topics.append("sniffing")

    if "help" in topics and len(topics) == 1:
        return _reply(intent="help", understood="You asked what you can ask.", headline="You can ask things like:",
                      lines=EXAMPLES + ["Times are read as this computer's local time; add 'UTC' to type UTC."])

    if "instances" in topics and not ({"blocking", "long", "waits", "deadlocks", "rca"} & set(topics)):
        items = instances.list_all()
        return _reply(intent="instances", understood="List the registered SQL Server instances.",
                      checks=["Instance registry"], headline=f"{len(items)} instance(s) registered.",
                      lines=[f"{i['name']} ({i['server']}, {i.get('environment') or 'no environment'}): "
                             f"{'collecting' if i.get('collect') else 'not collecting'}, "
                             f"alerts {'on' if i.get('alerts') else 'off'}" for i in items],
                      next=[{"label": "Manage instances", "hash": "instances"}])

    base = {"instance": inst_name, "database": db, "note": safety}

    # ---- a specific session
    if sid is not None:
        if "plan" in topics:
            r = _plan(inst, sid)
            return _reply(intent="plan", understood=f"Read the live execution plan of session {sid} on {inst_name}.",
                          checks=["Live execution plan (sys.dm_exec_query_statistics_xml)", "Plan interpreter"],
                          next=[{"label": f"Open plan for session {sid}", "plan": sid}], **base, **r)
        r = _session_info(inst, sid)
        return _reply(intent="session", understood=f"What session {sid} is doing on {inst_name} right now.",
                      checks=["Who is blocking (live)", "Long-running requests (live)"],
                      next=[{"label": "Who is blocking", "hash": "blocking"}, {"label": "Long-running & plans", "hash": "long"}],
                      **base, **r)

    # ---- a time in the past
    if window and not (live and window["kind"] != "relative"):
        wl = f"{window['begin_local']} to {window['end_local']}"
        if "deadlocks" in topics:
            hrs = int((datetime.now(timezone.utc) - datetime.strptime(window["begin_utc"], "%Y-%m-%d %H:%M:%S")
                       .replace(tzinfo=timezone.utc)).total_seconds() // 3600) + 1
            r = _deadlocks(inst, hrs, window)
            return _reply(intent="deadlocks", window=window, checks=["Deadlock history (system_health)"],
                          understood=f"Deadlocks on {inst_name}, {window['label']} ({wl}).",
                          next=[{"label": "Deadlocks", "hash": "deadlocks"}], **base, **r)
        if "sniffing" in topics:
            hrs = max(1, min(168, round(window["minutes"] / 60) or 1))
            r = _sniffing(inst, t, hrs)
            return _reply(intent="sniffing", window=window, checks=["Query Store: plans per query"],
                          understood=f"Parameter-sniffing suspects on {inst_name} over the last {hrs} hour(s).",
                          next=[{"label": "Query Store & sniffing", "hash": "qs"}], **base, **r)
        if re.search(r"\bincidents?\b", t) and "rca" not in topics:
            r = _incidents(inst_id, window)
            nxt = [{"label": "Analyze " + ("the first incident" if r.get("items") else "this window"),
                    "hash": "incident", "window": ({"start_utc": r["items"][0]["start_utc"], "end_utc": r["items"][0]["end_utc"]}
                                                   if r.get("items") else {"start_utc": window["begin_utc"], "end_utc": window["end_utc"]})}]
            r.pop("items", None)
            return _reply(intent="incidents", window=window, checks=["Incident detection (collector history)"],
                          understood=f"Incidents on {inst_name}, {window['label']} ({wl}).", next=nxt, **base, **r)
        r = _rca(window, inst_id, db)
        r.pop("analysis_source", None)
        return _reply(intent="rca", window=window,
                      checks=["Collector history for the window", "Correlation engine v0.5 (7 domains)"],
                      understood=f"Root cause on {where}, {window['label']} ({wl})."
                                 + (" Times were typed as UTC." if window["typed_as_utc"] else " Read as this computer's local time."),
                      next=[{"label": "Open full Incident analysis", "hash": "incident",
                             "window": {"start_utc": window["begin_utc"], "end_utc": window["end_utc"]}}], **base, **r)

    # ---- right now
    if "deadlocks" in topics:
        r = _deadlocks(inst, 24)
        return _reply(intent="deadlocks", checks=["Deadlock history (system_health), last 24 hours"],
                      understood=f"Recent deadlocks on {inst_name} (last 24 hours).",
                      next=[{"label": "Deadlocks", "hash": "deadlocks"}], **base, **r)
    if "sniffing" in topics:
        r = _sniffing(inst, t, 24)
        return _reply(intent="sniffing", checks=["Query Store: plans per query, last 24 hours"],
                      understood=f"Parameter-sniffing suspects on {inst_name} (last 24 hours).",
                      next=[{"label": "Query Store & sniffing", "hash": "qs"}], **base, **r)
    if "blocking" in topics:
        r = _blocking(inst, db)
        r.pop("chains", None)
        try:
            sl = sessions_mod.get_sessions("blocking", inst, with_kill=False, database=db)["sessions"]
            if sl:
                r["lines"] = r["lines"] + ["Who blocks whom:"] + [
                    f"  Session {x['session_id']} ({x.get('program_name') or '-'}, {x.get('host_name') or '-'} "
                    f"{x.get('ip_address') or ''}) " + (f"is blocked by {x['blocked_by']} for {x['duration']}"
                                                         if x.get("blocked_by") else f"is the head blocker for {x['duration']}")
                    for x in sl[:8]]
        except Exception:
            pass
        return _reply(intent="blocking", checks=["Who is blocking (live)", "Session list"],
                      understood=f"Who is blocking on {where} right now.",
                      next=[{"label": "Session list with KILL scripts", "hash": "blocking"}], **base, **r)
    if "long" in topics:
        r = _long(inst, db=db)
        r.pop("count", None)
        ts = r.pop("top_session", None)
        nxt = [{"label": "Long-running & plans", "hash": "long"}]
        if ts:
            nxt.append({"label": f"Plan for session {ts}", "plan": ts})
        return _reply(intent="long", checks=["Long-running requests (live, over 30s)"],
                      understood=f"Queries running long on {where} right now.", next=nxt, **base, **r)
    doms = [x[4:] for x in topics if x.startswith("dom_")]
    if doms:
        slug = doms[0]
        r = domains.summary(slug, inst, db)
        if not db:
            r["lines"].append("This covers every database on the instance. Name one (\"how is the log for "
                              "BlockingLab?\") or pick it in the Database box to see only that database.")
        return _reply(intent="domain", checks=[f"{domains.DOMAIN_LABEL[domains.SLUGS[slug]]} page (live DMVs)"],
                      understood=f"How {domains.DOMAIN_LABEL[domains.SLUGS[slug]]} looks on {where} right now.",
                      next=[{"label": f"Open {domains.DOMAIN_LABEL[domains.SLUGS[slug]]}", "hash": slug}], **base, **r)
    if "waits" in topics and "rca" not in topics:
        r = _waits(inst)
        r.pop("top", None)
        return _reply(intent="waits", checks=["Wait statistics (delta since last sample)"],
                      understood=f"What {inst_name} is waiting on.",
                      next=[{"label": "Wait statistics", "hash": "waits"}], **base, **r)
    if "incidents" in topics and "rca" not in topics:
        r = _incidents(inst_id, None, 24)
        items = r.pop("items", [])
        nxt = [{"label": "Analyze the latest incident", "hash": "incident",
                "window": {"start_utc": items[0]["start_utc"], "end_utc": items[0]["end_utc"]}}] if items else \
              [{"label": "Incident analysis", "hash": "incident"}]
        return _reply(intent="incidents", checks=["Incident detection (collector history, 24 hours)"],
                      understood=f"Incidents on {inst_name} in the last 24 hours.", next=nxt, **base, **r)

    if {"rca", "health"} & set(topics) or unsafe or (named_db and not topics):
        return _reply(intent="now", understood=f"Is anything wrong on {where} right now, and why?", **base,
                      **_now_triage(inst, inst_id, db))

    return _reply(intent="unknown", understood="I couldn't match that to a check.",
                  headline="I didn't understand that one. I answer questions about blocking, long-running queries, "
                           "waits, deadlocks, parameter sniffing, plans, incidents and root cause.",
                  lines=["Try one of these:"] + EXAMPLES[:6], **base)


def _now_triage(inst, inst_id, db=None) -> dict:
    """'Why is the app slow right now?' - check every live signal, then the last hour of history.
    With a database: blocking, long-running queries, file I/O and log are that database's own;
    waits, CPU and memory are instance-wide and labelled so."""
    checks = ["Who is blocking (live)", "Long-running requests (live)", "Wait statistics (delta, instance-wide)",
              "Deadlocks (last hour)", "Incident detection (last hour)"]
    b, lr, w, dl = _blocking(inst, db), _long(inst, db=db), _waits(inst), _deadlocks(inst, 1)
    lines, nxt = [], []
    found = []
    if b["severity"] != "CLEAR":
        found.append("blocking")
        lines.append("BLOCKING: " + b["headline"])
        lines += ["  " + x for x in b["lines"][:3]]
        nxt.append({"label": "Who is blocking", "hash": "blocking"})
    if lr["severity"] != "CLEAR":
        found.append("long-running queries")
        lines.append("LONG-RUNNING: " + lr["headline"])
        lines += ["  " + x for x in lr["lines"][:2]]
        if lr.get("top_session"):
            nxt.append({"label": f"Plan for session {lr['top_session']}", "plan": lr["top_session"]})
    if db:
        checks += [f"Data and log file I/O of {db}", f"Transaction log of {db}"]
        for slug, label in (("io", "I/O"), ("log", "LOG")):
            try:
                p = domains.page(slug, inst, db)
            except Exception as exc:
                lines.append(f"{label}: could not read ({type(exc).__name__}).")
                continue
            if p["status"] in ("HOT", "WATCH"):
                found.append(f"{db} {label.lower()}")
                lines.append(f"{label} ({db}): {p['headline']}" + (": " + "; ".join(p["reasons"]) if p["reasons"] else ""))
            elif not p["tiles"] or p["status"] == "NO DATA":
                lines.append(f"{label} ({db}): no data for this database.")
            else:
                lines.append(f"{label} ({db}): {p['status'].lower()}. " + "; ".join(f"{t['label']} {t['value']}" for t in p["tiles"][:2]))
            nxt.append({"label": f"{label.title()} page for {db}", "hash": slug})
    if dl["severity"] != "CLEAR":
        if not db:     # a deadlock is not pinned to one database here; listed as instance-wide context instead
            found.append("deadlocks")
        lines.append(("DEADLOCKS (instance-wide, not necessarily in " + db + "): " if db else "DEADLOCKS: ") + dl["headline"])
    lines.append(("WAITS (instance-wide, shared by every database): " if db else "WAITS: ") + w["headline"]
                 + (" " + w["top"]["meaning"] if w.get("top") else ""))
    inc = _incidents(inst_id, None, 1)
    inc_involves_db = None
    if inc.get("items"):
        x = inc["items"][0]
        win = {"begin_utc": x["start_utc"], "end_utc": x["end_utc"],
               "begin_local": _fmt_local(datetime.strptime(x["start_utc"][:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)),
               "end_local": _fmt_local(datetime.strptime(x["end_utc"][:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc))}
        r = _rca(win, inst_id, db)
        inc_involves_db = r.get("db_involved")
        lines.append("LAST HOUR: an incident was detected on the instance (" + x["label"] + "). " + r["headline"])
        if db:
            lines += ["  " + l for l in r["lines"] if l.startswith("DATABASE") or l.startswith("  ")][:3]
        nxt.insert(0, {"label": "Open the incident's root cause", "hash": "incident",
                       "window": {"start_utc": x["start_utc"], "end_utc": x["end_utc"]}})
        checks.append("Correlation engine v0.5")
    what = f"{db}" if db else "the server"
    if found:
        sev = "HIGH" if "blocking" in found and b["severity"] == "HIGH" else "MEDIUM"
        head = f"Something is wrong for {what} right now: " + ", ".join(found) + "."
    elif inc.get("items") and db and inc_involves_db is False:
        sev, head = "LOW", (f"Nothing is wrong for {db} right now. There was an incident on the instance in the last "
                            f"hour, but no blocking or long-running request in {db} was part of it.")
    elif inc.get("items"):
        sev, head = "MEDIUM", ("Nothing is wrong this minute, but there was an incident in the last hour"
                               + (f" that involved {db}." if db else "."))
    else:
        sev = "CLEAR"
        head = (f"Nothing is wrong for {db} right now: no blocking and no long-running queries in it, its files "
                "and log look normal." if db else
                "Nothing is wrong on the server right now: no blocking, no long-running queries, no recent deadlocks.")
        lines.append("If users still say it's slow, the delay is probably outside SQL Server (application, network) "
                     "or it already ended. Ask 'what happened in the last 2 hours?' or name the time they saw it.")
    nxt.append({"label": "Overview", "hash": "overview"})
    return {"severity": sev, "headline": head, "lines": lines, "checks": checks, "next": nxt}
