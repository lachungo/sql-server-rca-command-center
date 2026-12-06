"""
RCA Command Center - capture every page for an article or a video (v0.8.2)

Screenshots: every page listed in the console's sidebar (so pages added later are included
automatically), every sub-tab, every detected incident, every deadlock graph, live plan,
Query Store plan and KILL-script panel, and every suggested question, numbered in reading
order, with a contact sheet (index.html) to pick from while writing. Each run gets its own
folder; nothing is overwritten.
Video: a scripted walkthrough of the same pages (typing questions, scrolling), recorded
by the browser itself at 1600x900, saved as .webm and, if ffmpeg is installed, .mp4.

It only reads: it opens pages and types questions; it changes nothing on SQL Server.
The console must already be running (python .\\dashboard.py).

    python capture.py                      # screenshots + video
    python capture.py --no-video           # screenshots only
    python capture.py --video-only
    python capture.py --instance 1 --window "2026-12-05 22:08:45" "2026-12-05 22:15:56"
"""
from __future__ import annotations

import argparse
import html
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

URL = "http://127.0.0.1:8765/"
W, H = 1600, 900


EXTRA_QUESTIONS = [  # asked after the suggestion chips shown under the Ask box
    "Who blocks whom?",
    "Why was the app slow yesterday around 5:10pm?",
    "Any incidents yesterday?",
    "Is tempdb OK?",
    "How is the transaction log?",
    "Is the disk slow?",
    "kill session 60",
]
MAX_PER_KIND = 40   # most drawers (plans, incidents, graphs) captured per page


def browser(p):
    for ch in ("chrome", "msedge", None):
        try:
            return p.chromium.launch(channel=ch) if ch else p.chromium.launch()
        except Exception:
            continue
    sys.exit("No browser found. Install Chrome or Edge, or run: python -m playwright install chromium")


def prime(page, base, inst):
    page.goto(base, wait_until="domcontentloaded")
    if inst:
        page.evaluate(f"localStorage.setItem('rcacc.inst', '{inst}')")
    page.evaluate("localStorage.setItem('rcacc.qsdb', 'BlockingLab')")


def settle(page, ms=2500):
    page.wait_for_timeout(ms)
    try:
        page.wait_for_load_state("networkidle", timeout=8000)
    except Exception:
        pass


def go(page, base, hsh, ms=2500):
    page.goto(base + "#" + hsh, wait_until="domcontentloaded")
    settle(page, ms)


def open_incident(page, window):
    if window:
        page.evaluate(f"""(() => {{ pendingWindow = {{start_utc: '{window[0]}', end_utc: '{window[1]}'}}; }})()""")
    page.evaluate("location.hash = 'incident'")
    settle(page, 4000)


def ask(page, q, ms=2500):
    page.fill("#askq", "")
    page.type("#askq", q, delay=35)
    page.click("#askgo")
    settle(page, ms)


# ------------------------------------------------------------------ screenshots
def nav_pages(page):
    """Every page in the sidebar, so pages added later are captured without changing this script."""
    return page.eval_on_selector_all("nav a[data-v]", "els => els.map(e => [e.dataset.v, e.childNodes[0].textContent.trim()])")


def subtitle(page, hsh):
    try:
        return page.inner_text(f"#v-{hsh} .title .sub", timeout=1500).split("\n")[0]
    except Exception:
        return ""


def slug(t):
    return "".join(c if c.isalnum() else "_" for c in t.lower()).strip("_")[:40]


DB_PAGES = ["overview", "incident", "blocking", "long", "io", "log", "cpu", "qs"]   # pages that can be scoped to a database


def screenshots(p, base, out: Path, inst, window, databases=None):
    out.mkdir(parents=True, exist_ok=True)
    b = browser(p)
    ctx = b.new_context(viewport={"width": W, "height": H}, device_scale_factor=1.5)
    page = ctx.new_page()
    prime(page, base, inst)
    shots, n = [], 0

    def shot(name, caption, full=True):
        nonlocal n
        n += 1
        f = out / f"{n:03d}_{name}.png"
        try:
            page.screenshot(path=str(f), full_page=full)
        except Exception as exc:
            print(f"  skipped {name}: {exc}")
            return
        shots.append((f.name, caption))
        print(f"  {f.name}")

    def drawers(selector, name, caption, wait=2500):
        count = min(page.locator(selector).count(), MAX_PER_KIND)
        for i in range(count):
            el = page.locator(selector).nth(i)
            label = (el.get_attribute("data-qp") or el.get_attribute("data-plan") or el.get_attribute("data-big")
                     or el.get_attribute("data-kill") or str(i + 1))
            try:
                el.scroll_into_view_if_needed(timeout=3000)
                el.click(timeout=3000)
            except Exception:
                continue
            page.wait_for_timeout(wait)
            shot(f"{name}_{label}", caption.format(label=label), full=False)
            page.keyboard.press("Escape")
            page.wait_for_timeout(300)

    go(page, base, "overview", 4000)
    pages = nav_pages(page)
    for hsh, label in pages:
        if hsh == "incident":
            open_incident(page, window)
        else:
            go(page, base, hsh, 3500 if hsh in ("deadlocks", "qs", "blocking") else 2500)
        shot(slug(label), f"{label}: {subtitle(page, hsh)}")
        if hsh == "incident":
            items = min(page.locator("#inc-list .inc").count(), MAX_PER_KIND)
            for i in range(1, items):
                page.locator("#inc-list .inc").nth(i).click()
                page.wait_for_timeout(3500)
                shot(f"incident_{i + 1}", f"Incident analysis: incident {i + 1} of {items}")
        drawers(f"#v-{hsh} [data-kill]", "kill_script_session", "KILL script for head blocker session {label}: approval-gated, never run by the console.")
        drawers(f"#v-{hsh} [data-plan]", "live_plan_session", "Live execution plan of session {label}, drawn and interpreted.", 3500)
        drawers(f"#v-{hsh} [data-qp]", "query_store_plan", "Query Store plan {label}: graphical plan and interpretation.", 3500)
        drawers(f"#v-{hsh} [data-big]", "deadlock_graph", "Deadlock graph {label}, the same picture SSMS draws from the .xdl.")
        # every sub-tab on the page (Who blocks whom / Chains, wait views, ...)
        tabs = page.locator(f"#v-{hsh} .subtabs button:not(.on)")
        for i in range(tabs.count()):
            t = page.locator(f"#v-{hsh} .subtabs button:not(.on)").first
            tl = t.inner_text().strip()
            t.click()
            page.wait_for_timeout(2500)
            shot(f"{slug(label)}__{slug(tl)}", f"{label} · {tl}")

    go(page, base, "overview", 3000)
    chips = page.eval_on_selector_all("#askchips .chip", "els => els.map(e => e.textContent.trim())")
    for q in [c for c in chips if c.lower() != "help"] + EXTRA_QUESTIONS:
        go(page, base, "overview", 1500)
        ask(page, q, 4000)
        page.evaluate("window.scrollTo(0, 0)")
        shot("ask_" + slug(q), f"Ask in plain English: \u201c{q}\u201d", full=False)

    # ---- second pass: the same pages scoped to one database at a time (header "Database" box)
    import json as _json
    import urllib.request
    try:
        all_dbs = _json.loads(urllib.request.urlopen(base + "api/databases" + (f"?inst={inst}" if inst else ""),
                                                     timeout=10).read()).get("databases", [])
    except Exception:
        all_dbs = []
    wanted = [d for d in (databases or []) if d in all_dbs] or [d for d in ("BlockingLab",) if d in all_dbs] or all_dbs[:1]
    for dbn in wanted:
        page.evaluate(f"localStorage.setItem('rcacc.db', {_json.dumps(dbn)}); localStorage.setItem('rcacc.blkview', 'list')")
        page.reload(wait_until="domcontentloaded")   # the console reads the Database box setting at page load
        settle(page, 2500)
        for hsh in DB_PAGES:
            if hsh == "incident":
                open_incident(page, window)
            else:
                go(page, base, hsh, 3000)
            shot(f"db_{slug(dbn)}__{hsh}", f"Scoped to database {dbn}: {subtitle(page, hsh)}")
        for q in (f"Why is {dbn} slow?", f"How is the log for {dbn}?"):
            go(page, base, "overview", 1500)
            ask(page, q, 4000)
            page.evaluate("window.scrollTo(0, 0)")
            shot("ask_" + slug(q), f"Ask in plain English, scoped by naming the database: \u201c{q}\u201d", full=False)
    if all_dbs:
        page.evaluate("localStorage.removeItem('rcacc.db')")
        page.reload(wait_until="domcontentloaded")
        settle(page, 2000)
        wrong = all_dbs[0] + "X"
        go(page, base, "overview", 1500)
        ask(page, f"Why is {wrong} slow?", 4000)
        page.evaluate("window.scrollTo(0, 0)")
        shot("ask_unknown_database", f"A database name that does not exist (\u201c{wrong}\u201d): the console says so and suggests the closest names.", full=False)
    b.close()

    cards = "\n".join(f'<figure id="{html.escape(f)}"><img src="{html.escape(f)}" loading="lazy"><figcaption><b>{html.escape(f)}</b><br>'
                      f'{html.escape(c)}</figcaption></figure>' for f, c in shots)
    toc = "".join(f'<li><a href="#{html.escape(f)}">{html.escape(f)}</a></li>' for f, _ in shots)
    (out / "index.html").write_text(f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>RCA Command Center captures</title>
<style>body{{font:14px Segoe UI,sans-serif;background:#f4f6fa;margin:24px}}figure{{background:#fff;border:1px solid #d6dbe6;
border-radius:8px;padding:10px;margin:0 0 22px}}img{{width:100%;border-radius:4px}}figcaption{{margin-top:6px;color:#334}}
ol{{columns:3;font-size:12px}}</style></head>
<body><h1>RCA Command Center: {len(shots)} captures</h1><p>Captured {datetime.now():%Y-%m-%d %H:%M} from {html.escape(base)}</p>
<ol>{toc}</ol>{cards}</body></html>""", encoding="utf-8")
    return len(shots)


# ------------------------------------------------------------------ video
def video(p, base, out: Path, inst, window):
    vdir = out / "_video_tmp"
    vdir.mkdir(parents=True, exist_ok=True)
    b = browser(p)
    ctx = b.new_context(viewport={"width": W, "height": H}, record_video_dir=str(vdir),
                        record_video_size={"width": W, "height": H})
    page = ctx.new_page()
    prime(page, base, inst)

    def scroll_through(step=420, pause=900):
        hgt = page.evaluate("document.body.scrollHeight")
        y = 0
        while y + H < hgt:
            y += step
            page.evaluate(f"window.scrollTo({{top: {y}, behavior: 'smooth'}})")
            page.wait_for_timeout(pause)
        page.wait_for_timeout(800)
        page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.wait_for_timeout(700)

    go(page, base, "overview", 4500)
    page.wait_for_timeout(2500)
    ask(page, "Why is the app slow right now?", 4500)
    ask(page, "Why was the app slow yesterday around 5:10pm?", 5000)
    open_incident(page, window)
    page.wait_for_timeout(1500)
    scroll_through()
    for hsh, _ in nav_pages(page):
        if hsh in ("incident", "overview"):
            continue
        go(page, base, hsh, 3000)
        if hsh == "blocking" and page.locator("[data-kill]").count():
            page.locator("[data-kill]").first.click()
            page.wait_for_timeout(4000)
            page.keyboard.press("Escape")
        if hsh == "deadlocks" and page.locator("[data-big]").count():
            page.locator("[data-big]").first.click()
            page.wait_for_timeout(4000)
            page.keyboard.press("Escape")
        if hsh == "qs" and page.locator("[data-qp]").count():
            page.locator("[data-qp]").first.click()
            page.wait_for_timeout(5000)
            page.keyboard.press("Escape")
        scroll_through(pause=650)
    go(page, base, "overview", 2500)
    ask(page, "kill session 60", 4500)
    page.wait_for_timeout(2000)
    page.close()
    ctx.close()
    b.close()
    webm = next(vdir.glob("*.webm"), None)
    if not webm:
        print("  no video was written")
        return None
    final = out / "rca_command_center_walkthrough.webm"
    shutil.move(str(webm), final)
    shutil.rmtree(vdir, ignore_errors=True)
    ff = shutil.which("ffmpeg")
    if ff:
        mp4 = final.with_suffix(".mp4")
        subprocess.run([ff, "-y", "-loglevel", "error", "-i", str(final), "-c:v", "libx264", "-preset", "veryfast",
                        "-crf", "20", "-pix_fmt", "yuv420p", str(mp4)], check=False)
        if mp4.exists():
            return mp4
    return final


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default=URL)
    ap.add_argument("--out", default=None, help="folder (default: captures\\<date-time>)")
    ap.add_argument("--instance", default=None, help="instance id from the Instances page (default: the one last picked)")
    ap.add_argument("--window", nargs=2, metavar=("BEGIN_UTC", "END_UTC"), help="incident window to show (default: latest)")
    ap.add_argument("--database", nargs="*", default=None, help="databases to capture scoped views for (default: BlockingLab)")
    ap.add_argument("--no-video", action="store_true")
    ap.add_argument("--video-only", action="store_true")
    a = ap.parse_args()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        sys.exit("Playwright is not installed: python -m pip install playwright")
    import urllib.request
    try:
        urllib.request.urlopen(a.url + "api/meta", timeout=5).read()
    except Exception:
        sys.exit(f"The console is not answering at {a.url}. Start it first: python .\\dashboard.py")
    out = Path(a.out) if a.out else Path(__file__).resolve().parent / "captures" / datetime.now().strftime("%Y%m%d_%H%M")
    t = time.time()
    with sync_playwright() as p:
        if not a.video_only:
            print("Screenshots ->", out)
            n = screenshots(p, a.url, out, a.instance, a.window, a.database)
            print(f"  {n} screenshots + index.html")
        if not a.no_video:
            print("Video (a walkthrough of every page) ->", out)
            v = video(p, a.url, out, a.instance, a.window)
            print("  ", v)
    print(f"Done in {time.time() - t:.0f} s. Open {out / 'index.html'}")


if __name__ == "__main__":
    main()
