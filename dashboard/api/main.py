"""Phase 6: the live dashboard's service. run_dashboard.py starts it.

It streams what the controller writes to data/telemetry.sqlite (each switch's features and port
rates, the detector's verdicts, the blocks and the controller's settings) to the React page in
dashboard/web with server-sent events, along with the request logs of the scenario run going on,
and serves the page itself.

The stream, from /api/stream:
    hello     the lab map and the server's clock
    rows      new rows of every table ({"tables": {...}, "models": {...}}), about twice a second.
              Its id is a cursor, the last rowid read from each table: a browser that reconnects
              sends it back, so the page gets no row twice
    run       the scenario run going on changed: {"name", "scenario", "start_time"}, the last
              two from its started.json (null until it's written)
    requests  new requests of the run going on: {"rows": [[time, "web" or "udp", 1 if answered]]}.
              A stream starts with all of the run's requests so far, so a page clears its
              requests when it gets "hello"
    reset     a new database has replaced the one read: forget its rows
    waiting   there's no database yet (the controller hasn't started)
"""
import asyncio
import json
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from dashboard.api.detector import model_info
from dashboard.api.lab import lab_map
from dashboard.api.rows import Reader, decode_cursor, encode_cursor, has_rows
from dashboard.api.run_log import RunTail

WEB = Path(__file__).resolve().parents[1] / "web"
BACKLOG_S = 600   # the rows a page gets when it connects: the last ten minutes
EVERY_S = 0.5     # how often the stream looks for new rows
HEARTBEAT_S = 15  # an idle stream sends a comment this often, so nothing in between closes it
RETRY_MS = 2000   # how soon a browser reconnects after the stream breaks

NOT_BUILT = """<!doctype html><meta charset="utf-8"><title>SDN DDoS defense</title>
<body style="font: 16px system-ui, sans-serif; max-width: 40em; margin: 3em auto; line-height: 1.5">
<h1 style="font-size: 1.4em">The page isn't built yet</h1>
<p>The service is running and streaming from <code>{db}</code>. Build the page once, then reload:</p>
<pre style="background: #f2f2f2; padding: 1em">cd dashboard/web
npm ci
npm run build</pre>"""


def sse(event, data, event_id=None):
    """One server-sent event."""
    head = f"event: {event}\n" + (f"id: {event_id}\n" if event_id else "")
    return head + "data: " + json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n\n"


def new_models(batch, sent):
    """The models named by sessions in the batch that this stream hasn't described yet."""
    sessions = batch.get("sessions", {"columns": [], "rows": []})
    column = sessions["columns"].index("model") if "model" in sessions["columns"] else None
    paths = {row[column] for row in sessions["rows"] if column is not None and row[column]}
    return sorted(paths - sent)


async def stream(db, runs, cursor, backlog_s=BACKLOG_S, every_s=EVERY_S, is_disconnected=None):
    """The events for one page. cursor: where a reconnecting page left off, or None."""
    reader, tail = Reader(db), RunTail(runs) if runs else None
    sent_models, waiting, quiet_since, first = set(), False, time.monotonic(), True
    yield f"retry: {RETRY_MS}\n" + sse("hello", {"topology": lab_map(), "now": time.time(), "db": str(db)})
    try:
        while not (is_disconnected and await is_disconnected()):
            out = []
            opened = await asyncio.to_thread(reader.open)
            if reader.db is None:
                if not waiting:
                    out.append(sse("waiting", {"db": str(db)}))
                waiting = True
            else:
                waiting = False
                if opened and not first:
                    out.append(sse("reset", {}))  # a new file: what the page has is from the old one
                if opened and (cursor is None or not first):
                    batch, cursor = await asyncio.to_thread(reader.since, time.time() - backlog_s)
                else:
                    batch, cursor = await asyncio.to_thread(reader.after, cursor)
                first = False
                models = {}
                for path in new_models(batch, sent_models):
                    models[path] = await asyncio.to_thread(model_info, path)
                    sent_models.add(path)
                if has_rows(batch) or models:
                    out.append(sse("rows", {"tables": batch, "models": models}, encode_cursor(cursor)))
            if tail:
                news = await asyncio.to_thread(tail.read)
                if news["changed"] or news["started"]:
                    started = tail.started or {}
                    out.append(sse("run", {"name": news["run"], "scenario": started.get("scenario"),
                                           "start_time": started.get("start_time")}))
                if news["rows"]:
                    out.append(sse("requests", {"rows": news["rows"]}))
            if out:
                quiet_since = time.monotonic()
                yield "".join(out)
            elif time.monotonic() - quiet_since >= HEARTBEAT_S:
                quiet_since = time.monotonic()
                yield ": still here\n\n"
            await asyncio.sleep(every_s)
    finally:
        reader.close()


def create_app(db, runs=None, web=WEB, backlog_s=BACKLOG_S, every_s=EVERY_S):
    app = FastAPI(title="SDN DDoS defense dashboard", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/api/hello")
    def hello():
        """Tells the page it's being served live, and with what."""
        return {"live": True, "db": str(db), "db_exists": Path(db).exists(), "topology": lab_map(),
                "now": time.time()}

    @app.get("/api/stream")
    async def events(request: Request):
        cursor = decode_cursor(request.headers.get("last-event-id"))
        return StreamingResponse(stream(db, runs, cursor, backlog_s, every_s, request.is_disconnected),
                                 media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    runs_folder = Path(web) / "public" / "runs"
    if runs_folder.is_dir():  # runs exported after the page was built show up without building it again
        app.mount("/runs", StaticFiles(directory=runs_folder), name="runs")
    page = Path(web) / "dist"
    if (page / "index.html").exists():
        app.mount("/", StaticFiles(directory=page, html=True), name="page")
    else:
        @app.get("/", response_class=HTMLResponse)
        def not_built():
            return NOT_BUILT.format(db=db)
    return app
