"""FastAPI server: REST + WebSocket API and static dashboard."""
from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .engine import Engine

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
engine = Engine()
clients: set[WebSocket] = set()
state = {"speed": 1.0}


async def broadcast(msg: dict):
    dead = []
    for ws in list(clients):
        try:
            await ws.send_json(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)


async def loop():
    while True:
        await asyncio.sleep(1.0 / state["speed"])
        if engine.paused:
            continue
        try:
            msg = await asyncio.to_thread(engine.step)
            await broadcast(msg)
        except Exception as e:  # keep the loop alive during a demo
            import traceback
            traceback.print_exc()
            await broadcast({"type": "error", "message": str(e)})


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(loop())
    yield
    task.cancel()


app = FastAPI(title="Doomsday Multiverse Protocol", lifespan=lifespan)


class Action(BaseModel):
    type: str
    target: str
    incident_id: int | None = None


class Toggle(BaseModel):
    enabled: bool


class Speed(BaseModel):
    speed: float


@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")


@app.get("/api/topology")
def topology():
    return engine.topology()


@app.get("/api/state")
def full_state():
    with engine.lock:
        return {"kpi": engine.kpi(), "devices": engine.devices(), "externals": engine.externals(),
                "incidents": engine.incidents(), "scenarios": engine.sim.active(),
                "alerts": [engine._alert_light(a) for a in list(engine.det.alerts.values())[-80:]],
                "history": list(engine.history), "auto": engine.auto, "paused": engine.paused,
                "speed": state["speed"], "response": engine.resp.snapshot(), "events": engine.sim.events[-60:],
                "actions": engine.action_catalog()}


@app.get("/api/model")
def model():
    return engine.metrics


@app.post("/api/scenario/{key}")
def scenario(key: str):
    try:
        with engine.lock:
            sc = engine.sim.start(key)
        return {"ok": True, "scenario": sc.name}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/stop")
def stop():
    with engine.lock:
        engine.sim.stop_all()
    return {"ok": True}


@app.post("/api/reset")
def reset():
    engine.reset()
    return {"ok": True}


@app.post("/api/auto")
def auto(t: Toggle):
    engine.auto = t.enabled
    return {"auto": engine.auto}


@app.post("/api/pause")
def pause(t: Toggle):
    engine.paused = t.enabled
    return {"paused": engine.paused}


@app.post("/api/speed")
def speed(s: Speed):
    state["speed"] = max(0.25, min(4.0, s.speed))
    return state


@app.post("/api/action")
def action(a: Action):
    try:
        return engine.act(a.type, a.target, incident_id=a.incident_id)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/multiverse/{incident_id}")
async def run_multiverse(incident_id: int):
    try:
        return await asyncio.to_thread(engine.run_multiverse, incident_id)
    except KeyError:
        raise HTTPException(404, "incident not found")


@app.get("/api/multiverse/{incident_id}")
def get_multiverse(incident_id: int):
    mv = engine.multiverse.get(incident_id)
    if not mv:
        raise HTTPException(404, "no multiverse run for this incident")
    return mv


@app.post("/api/multiverse/{incident_id}/apply/{universe_id}")
def apply_universe(incident_id: int, universe_id: int):
    try:
        return engine.apply_universe(incident_id, universe_id)
    except (KeyError, IndexError):
        raise HTTPException(404, "run the multiverse simulation first")


@app.get("/api/device/{dev_id}")
def device(dev_id: str):
    return engine.device_detail(dev_id)


@app.get("/api/incident/{incident_id}/report", response_class=PlainTextResponse)
def report(incident_id: int):
    try:
        md = engine.report(incident_id)
    except KeyError:
        raise HTTPException(404, "incident not found")
    return PlainTextResponse(md, headers={"Content-Disposition": f"attachment; filename=incident-{incident_id}.md"})


@app.websocket("/ws")
async def ws(websocket: WebSocket):
    await websocket.accept()
    clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        clients.discard(websocket)


app.mount("/static", StaticFiles(directory=FRONTEND), name="static")
