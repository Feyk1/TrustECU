"""TrustECU command-line client for the B03 contract.

Signs on the host, talks to the non-secure gateway over the QEMU UART unix
socket and prints the device decision. The private key never leaves the host.
"""

import argparse
import sys

from host.bridge.api import BridgeSession
from host.bridge.serial_pump import iter_lines
from host.common import models, transport, uds

DEFAULT_SOCKET = "artifacts/serial.sock"
DEFAULT_KEY = "artifacts/test-keys/vehicle-cmd-priv.pem"
DEFAULT_PAYLOAD = "TRUSTECU-CAL-001"


def _print_result(response, latency):
    if response is None:
        print("ERROR no response")
        return 1
    status = response.get("status", models.STATUS_ERROR)
    reason = response.get("reason", models.REASON_INTERNAL)
    nrc = uds.nrc_for(reason)
    suffix = ""
    data = response.get("data", "")
    if data and reason == models.REASON_OK:
        suffix = " data=%s" % data
    nrc_text = (" nrc=0x%02x" % nrc) if nrc else ""
    print("%s %s%s%s latency=%dms" % (status, reason, nrc_text, suffix, latency))
    return 0 if status == models.STATUS_OK else 1


def _print_state(session):
    counters, response, latency = session.state()
    if counters is None:
        return _print_result(response, latency)
    print("allowed=%d denied=%d last_counter=%d latency=%dms" %
          (counters["allowed"], counters["denied"],
           counters["last_counter"], latency))
    return 0


def _claim_hex(value):
    """Render a check_iat ``b'...'`` byte-string claim as lowercase hex."""
    if isinstance(value, str) and value.startswith("b'") and value.endswith("'"):
        return value[2:-1].lower()
    return value


def _print_attest(session, nonce_hex):
    nonce = bytes.fromhex(nonce_hex) if nonce_hex else None
    claims, response, latency = session.attest(nonce)
    if claims is None:
        return _print_result(response, latency)
    print("OK ATTESTED latency=%dms" % latency)
    print("  boot_seed=%s" % _claim_hex(claims.get("BOOT_SEED")))
    print("  instance_id=%s" % _claim_hex(claims.get("INSTANCE_ID")))
    print("  implementation_id=%s" % _claim_hex(claims.get("IMPLEMENTATION_ID")))
    components = claims.get("SW_COMPONENTS")
    count = len(components) if isinstance(components, list) else 0
    print("  lifecycle=%s client_id=%s sw_components=%d" %
          (claims.get("SECURITY_LIFECYCLE"), claims.get("CLIENT_ID"), count))
    return 0


def _print_read(session, did):
    response, latency = session.read(did)
    if response is None or response.get("reason") != models.REASON_OK:
        return _print_result(response, latency)
    raw = bytes.fromhex(response.get("data", ""))
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        text = raw.hex()
    print("OK VEHICLE_OK did=0x%04x data=%s latency=%dms" % (did, text, latency))
    return 0


def _ota_query(session, component):
    from host.common import ota
    response, _latency = session.ota_request(ota.OP_QUERY, component)
    info = ota.parse_query((response or {}).get("data"))
    if (response or {}).get("reason") != models.REASON_OK or info is None:
        return None, response
    return info, response


def _print_ota_info(component, info):
    from host.common import ota
    print("component=%d (%s) state=%s version=%s max_size=%d" %
          (component, ota.COMPONENT_NAMES.get(component, "?"), info["state_name"],
           ota.format_version(info["version"]), info["max_size"]))


def _run_ota(session, args):
    from host.common import ota
    if args.ota_command == "status":
        components = ([0, 1] if args.component is None else [args.component])
        for component in components:
            info, response = _ota_query(session, component)
            if info is None:
                return _print_result(response, 0)
            _print_ota_info(component, info)
        return 0

    from host.bridge.ota import OtaClient, OtaError
    try:
        client = OtaClient(session, args.package)
        if args.ota_command == "update":
            result = client.update(args.component)
            for component, info in result["ready"].items():
                _print_ota_info(component, info)
        elif args.ota_command == "rollback":
            result = client.rollback(args.component)
            for component, info in result.items():
                _print_ota_info(component, info)
        else:
            return 2
    except OtaError as error:
        print("ERROR %s" % error, file=sys.stderr)
        return 1
    print("OK OTA %s package=%s" % (args.ota_command, args.package))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="trustecu-cli")
    parser.add_argument("--socket", default=DEFAULT_SOCKET)
    parser.add_argument("--key", default=DEFAULT_KEY)
    parser.add_argument("--events", default=None,
                        help="append host decisions to this JSON log")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("state")
    read = commands.add_parser("read")
    read.add_argument("did", type=lambda value: int(value, 0))

    attest = commands.add_parser("attest")
    attest.add_argument("--nonce", default=None,
                        help="32-byte nonce in hex; generated when omitted")

    auth = commands.add_parser("auth")
    auth.add_argument("--payload", default=DEFAULT_PAYLOAD)

    challenge = commands.add_parser("challenge")
    challenge.add_argument("--payload", default=DEFAULT_PAYLOAD)

    calibrate = commands.add_parser("calibrate")
    calibrate.add_argument("--payload", default=DEFAULT_PAYLOAD)

    replay = commands.add_parser("replay")
    replay.add_argument("--payload", default=DEFAULT_PAYLOAD)

    forge = commands.add_parser("forge")
    forge.add_argument("--payload", default=DEFAULT_PAYLOAD)

    commands.add_parser("reset")
    commands.add_parser("watch")

    ota_parser = commands.add_parser("ota")
    ota_sub = ota_parser.add_subparsers(dest="ota_command", required=True)
    ota_status = ota_sub.add_parser("status")
    ota_status.add_argument("--component", type=int, default=None,
                            help="0=secure, 1=non-secure; both when omitted")
    ota_update = ota_sub.add_parser("update")
    ota_update.add_argument("--package", required=True,
                            help="OTA package dir (signed_*.bin + manifest.json)")
    ota_update.add_argument("--component", default="ns",
                            choices=["ns", "s", "both"])
    ota_rollback = ota_sub.add_parser("rollback")
    ota_rollback.add_argument("--package", required=True)
    ota_rollback.add_argument("--component", default="ns",
                              choices=["ns", "s", "both"])

    args = parser.parse_args(argv)

    wire = transport.SerialTransport(args.socket)
    session = BridgeSession(wire, args.key, args.events)
    try:
        session.connect()
    except RuntimeError as error:
        print("ERROR %s" % error, file=sys.stderr)
        return 2

    try:
        if args.command == "state":
            return _print_state(session)
        if args.command == "read":
            return _print_read(session, args.did)
        if args.command == "attest":
            return _print_attest(session, args.nonce)
        if args.command == "auth":
            return _print_result(*session.auth(args.payload.encode()))
        if args.command == "challenge":
            return _print_result(*session.auth_v2(args.payload.encode()))
        if args.command == "calibrate":
            return _print_result(*session.calibrate(args.payload.encode()))
        if args.command == "replay":
            first, first_ms, second, second_ms = session.replay_flow(
                args.payload.encode())
            _print_result(first, first_ms)
            _print_result(second, second_ms)
            return 0 if (second or {}).get("reason") == models.REASON_REPLAY else 1
        if args.command == "forge":
            return _print_result(*session.forge(args.payload.encode()))
        if args.command == "reset":
            return _print_result(*session.reset())
        if args.command == "ota":
            return _run_ota(session, args)
        if args.command == "watch":
            for line in iter_lines(wire):
                print(line, flush=True)
            return 0
        return 2
    finally:
        session.close()


if __name__ == "__main__":
    sys.exit(main())
