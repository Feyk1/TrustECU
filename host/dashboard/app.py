"""FastAPI dashboard over the TrustECU bridge (B04, ADR-007).

Presentation layer only: the browser talks to this server, which owns the
``BridgeSession`` (serial transport, signing key, attestation gate). The browser
never receives private keys or ITS content, and the server binds to 127.0.0.1.
"""

import asyncio
import json
import os
import threading

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from host.bridge.attacks import record_attack, run_live_attack
from host.bridge.eventlog import EventLog
from host.bridge.ota import OtaClient, OtaError
from host.common import models, ota

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
DEFAULT_EVENT_LOG = "artifacts/event.log"
DEFAULT_PACKAGE = "artifacts/ota/b05-ns"


def _read_text(session, did):
    try:
        response, _ = session.read(did)
    except Exception:
        return None
    if (response or {}).get("reason") != models.REASON_OK:
        return None
    try:
        return bytes.fromhex(response.get("data", "")).decode("ascii", "replace")
    except ValueError:
        return None


def _ota_info(session, component):
    try:
        response, _ = session.ota_request(ota.OP_QUERY, component)
    except Exception:
        return {"error": "unavailable"}
    info = ota.parse_query((response or {}).get("data"))
    if (response or {}).get("reason") != models.REASON_OK or info is None:
        return {"error": (response or {}).get("reason", models.REASON_INTERNAL)}
    return {"state": info["state_name"], "version": ota.format_version(info["version"]),
            "max_size": info["max_size"]}


def _claim(value):
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, str) and value.startswith("b'") and value.endswith("'"):
        return value[2:-1].lower()
    return value


def _attestation(session):
    gate = getattr(session, "gate", None)
    attested = bool(gate is not None and getattr(gate, "attested", False))
    document = {"attested": attested}
    if attested:
        claims = getattr(gate, "claims", None) or {}
        document["claims"] = {
            "boot_seed": _claim(claims.get("BOOT_SEED")),
            "instance_id": _claim(claims.get("INSTANCE_ID")),
            "implementation_id": _claim(claims.get("IMPLEMENTATION_ID")),
            "lifecycle": claims.get("SECURITY_LIFECYCLE"),
            "client_id": claims.get("CLIENT_ID"),
        }
        components = {}
        for entry in claims.get("SW_COMPONENTS") or []:
            sw_type = entry.get("SW_COMPONENT_TYPE")
            components[sw_type] = {
                "measurement_value": _claim(entry.get("MEASUREMENT_VALUE")),
                "version": entry.get("SW_COMPONENT_VERSION"),
            }
        document["measurements"] = components
    return document


def _measurements(session):
    expected = getattr(session, "expected_measurements", None)
    if not expected:
        return {}
    return {sw_type: value["measurement_value"].hex()
            for sw_type, value in expected.items()}


def _hardware_id():
    conf = os.path.join(os.getcwd(), "scripts", "trustecu_hw_id.conf")
    value = "unknown"
    try:
        with open(conf, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, raw = line.split("=", 1)
                if key.strip() == "TRUSTECU_HW_ID_VALUE":
                    value = raw.strip().strip('"').strip("'")
    except OSError:
        return "unknown"
    return value


def build_state(session):
    connection = "connected"
    try:
        counters, _, _ = session.state()
    except Exception:
        counters = None
        connection = "error"
    return {
        "connection": connection,
        "counters": counters,
        "vin": _read_text(session, models.DID_VIN),
        "sw_version": _read_text(session, models.DID_SW_VERSION),
        "attestation": _attestation(session),
        "measurements": _measurements(session),
        "ota": {"secure": _ota_info(session, ota.COMPONENT_SECURE),
                "non_secure": _ota_info(session, ota.COMPONENT_NONSECURE)},
        "panels": {
            "hardware_id": "%s (TLV 0x00A4, enforced by BL2)" % _hardware_id(),
            "encryption": "AES-256-KW + AES-256-CTR (NS)",
            "iak": "custom per-device (registered)",
        },
    }


class CommandRequest(BaseModel):
    action: str
    payload: str = "TRUSTECU-CAL-001"


class OtaRequest(BaseModel):
    action: str
    component: str = "ns"
    package: str | None = None


def create_app(session, package_dir=None, event_log=None):
    app = FastAPI(title="TrustECU", docs_url=None, redoc_url=None)
    package = package_dir or DEFAULT_PACKAGE
    log_path = event_log or DEFAULT_EVENT_LOG
    # One serial session, one request at a time. FastAPI runs sync handlers in a
    # thread pool; without this lock a 2-second state refresh can interleave with
    # a multi-chunk OTA write and steal its response.
    session_lock = threading.Lock()

    def _result(response, latency):
        return {"status": (response or {}).get("status", models.STATUS_ERROR),
                "reason": (response or {}).get("reason", models.REASON_INTERNAL),
                "data": (response or {}).get("data", ""),
                "latency_ms": latency}

    @app.get("/")
    def index():
        return FileResponse(os.path.join(STATIC_DIR, "index.html"))

    @app.get("/app.js")
    def script():
        return FileResponse(os.path.join(STATIC_DIR, "app.js"))

    @app.get("/style.css")
    def style():
        return FileResponse(os.path.join(STATIC_DIR, "style.css"))

    @app.get("/api/state")
    def state():
        with session_lock:
            return build_state(session)

    @app.post("/api/attest")
    def attest():
        with session_lock:
            claims, response, latency = session.attest()
            document = {"ok": claims is not None,
                        "reason": (response or {}).get("reason", models.REASON_INTERNAL)}
            if claims is not None:
                document["claims"] = _attestation(session).get("claims", {})
            return document

    @app.post("/api/command")
    def command(request: CommandRequest):
        payload = request.payload.encode()
        with session_lock:
            if request.action == "auth":
                return _result(*session.auth(payload))
            if request.action == "challenge":
                return _result(*session.auth_v2(payload))
            if request.action == "calibrate":
                return _result(*session.calibrate(payload))
            if request.action == "reset":
                response, latency = session.reset(payload)
                # A reset is a fresh boot: wait for the banner and resync.
                try:
                    session.transport.wait_for('"test":"ns_ready"', 30)
                    session.sync()
                except Exception:
                    pass
                return _result(response, latency)
            if request.action == "force_replay":
                first, first_ms, second, second_ms = session.replay_flow(payload)
                return {"first": _result(first, first_ms),
                        "second": _result(second, second_ms)}
            if request.action == "forge":
                return _result(*session.forge(payload))
        return JSONResponse({"error": "unknown action"}, status_code=400)

    class AttackRequest(BaseModel):
        action: str

    @app.post("/api/attack")
    def attack_action(request: AttackRequest):
        eventlog = EventLog(log_path)
        try:
            with session_lock:
                result = run_live_attack(session, request.action)
        except ValueError as error:
            return JSONResponse({"error": str(error)}, status_code=400)
        except Exception as error:  # noqa: BLE001
            return JSONResponse({"error": str(error)}, status_code=500)
        record_attack(eventlog, os.path.join("artifacts", "attack", "live.jsonl"),
                     os.path.join("artifacts", "attack", "evidence"), result)
        return result

    @app.get("/api/attack/report")
    def attack_report():
        report_path = os.path.join("artifacts", "attack", "report.jsonl")
        attacks = []
        if os.path.exists(report_path):
            with open(report_path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line:
                        try:
                            attacks.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        passed = sum(1 for item in attacks if item.get("passed"))
        return {"available": bool(attacks), "attacks": attacks,
                "summary": {"total": len(attacks), "passed": passed,
                            "failed": len(attacks) - passed}}

    @app.post("/api/ota")
    def ota_action(request: OtaRequest):
        try:
            with session_lock:
                if request.action == "status":
                    return build_state(session)["ota"]
                client = OtaClient(session, request.package or package)
                if request.action == "update":
                    return {"ok": True, "result": client.update(request.component)}
                if request.action == "rollback":
                    return {"ok": True, "result": client.rollback(request.component)}
        except (OtaError, ota.OtaPackageError) as error:
            return JSONResponse({"ok": False, "error": str(error)}, status_code=400)
        return JSONResponse({"error": "unknown action"}, status_code=400)

    @app.post("/api/reset")
    def reset():
        with session_lock:
            response, latency = session.reset()
            try:
                session.transport.wait_for('"test":"ns_ready"', 30)
                session.sync()
            except Exception:
                pass
            return _result(response, latency)

    async def _tail(websocket, path):
        position = 0
        if os.path.exists(path):
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                position = handle.tell()
        try:
            while True:
                if os.path.exists(path):
                    with open(path, "rb") as handle:
                        handle.seek(position)
                        chunk = handle.read()
                        position = handle.tell()
                    for line in chunk.splitlines():
                        text = line.decode("utf-8", "replace").strip()
                        if text:
                            await websocket.send_text(text)
                await asyncio.sleep(0.5)
        except (WebSocketDisconnect, RuntimeError):
            return

    @app.websocket("/api/ws")
    async def websocket_endpoint(websocket: WebSocket):
        await websocket.accept()
        await _tail(websocket, log_path)

    return app


def main():
    import argparse

    import uvicorn

    from host.bridge.api import BridgeSession
    from host.common import transport

    parser = argparse.ArgumentParser(description="TrustECU dashboard (B04)")
    parser.add_argument("--socket", default="artifacts/serial.sock")
    parser.add_argument("--key", default="artifacts/test-keys/vehicle-cmd-priv.pem")
    parser.add_argument("--events", default=DEFAULT_EVENT_LOG)
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    wire = transport.SerialTransport(args.socket, timeout=10.0)
    session = BridgeSession(wire, args.key, args.events)
    # Connect the serial before the image is loaded so the boot output is not
    # lost, but do not block on ns_ready: the endpoints read state as the boot
    # completes (the dashboard must be listening before demo.sh loads the image).
    try:
        wire.connect()
    except RuntimeError as error:
        print("warning: %s (dashboard starts without a device)" % error)

    app = create_app(session, args.package, args.events)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
