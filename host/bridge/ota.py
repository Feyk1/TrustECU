"""Host-side OTA orchestration for B05.

Drives the frozen ``type:"ota"`` contract through ``BridgeSession`` (which owns
the serial transport and the fail-closed attestation gate) and keeps the B14
measurements manifest in sync:

  - ``update`` stages the package images, installs, reboots, pins the package
    measurements in ``artifacts/measurements.json`` (so the gate can re-open for
    the new image) and confirms the trial with ``accept``.
  - ``rollback`` reboots without accepting and restores the previous manifest.
    On QEMU AN521 with NS encryption, MCUboot may preserve the factory trailer and
    keep the candidate; the returned state reflects what happened.

Every mutating step is gated (ADR-010): the bridge refuses to send it without a
verified attestation token, exactly like the signed UDS commands.
"""

import json
import os

from host.common import models, ota

IMAGE_FOR_COMPONENT = {
    ota.COMPONENT_SECURE: "s",
    ota.COMPONENT_NONSECURE: "ns",
}


class OtaError(Exception):
    """An OTA step failed or the expected post-condition did not hold."""


class OtaClient:
    def __init__(self, session, package_dir, measurements_path=None):
        self.session = session
        self.package = ota.load_package(package_dir)
        self.measurements_path = measurements_path or session.measurements_path
        self._backup = None

    # --- Low-level ops -----------------------------------------------------

    def _do(self, op, component=None, data_hex=None, offset=None, error=None):
        response, _latency = self.session.ota_request(
            op, component, data_hex, offset, error)
        reason = (response or {}).get("reason", models.REASON_INTERNAL)
        if response is None:
            raise OtaError("%s: no response" % op)
        return reason, response

    def query(self, component):
        reason, response = self._do(ota.OP_QUERY, component)
        info = ota.parse_query(response.get("data"))
        if reason != models.REASON_OK or info is None:
            raise OtaError("query(%d): %s" % (component, reason))
        return info

    def start(self, component):
        reason, _ = self._do(ota.OP_START, component)
        if reason != models.REASON_OK:
            raise OtaError("start(%d): %s" % (component, reason))

    def write_image(self, component, image):
        for base, blob in ota.image_segments(image):
            for offset, hex_chunk in ota.chunks(blob):
                reason, _ = self._do(ota.OP_WRITE, component,
                                     data_hex=hex_chunk, offset=base + offset)
                if reason != models.REASON_OK:
                    raise OtaError("write(%d)@%d: %s"
                                   % (component, base + offset, reason))

    def finish(self, component):
        reason, _ = self._do(ota.OP_FINISH, component)
        if reason != models.REASON_OK:
            raise OtaError("finish(%d): %s" % (component, reason))

    def install(self):
        reason, _ = self._do(ota.OP_INSTALL)
        if reason != models.REASON_OTA_REBOOT:
            raise OtaError("install: %s" % reason)

    def accept(self):
        reason, _ = self._do(ota.OP_ACCEPT)
        if reason != models.REASON_OK:
            raise OtaError("accept: %s" % reason)

    def reject(self, error=0):
        reason, _ = self._do(ota.OP_REJECT, error=error)
        if reason not in (models.REASON_OK, models.REASON_OTA_REBOOT):
            raise OtaError("reject: %s" % reason)

    def reboot(self):
        if not self.session.reboot_device():
            raise OtaError("device did not reboot")

    def _attest(self):
        claims, response, _latency = self.session.attest()
        if claims is None:
            raise OtaError("attestation failed after reboot: %s"
                           % ((response or {}).get("reason", "?")))
        return claims

    # --- Manifest bookkeeping ---------------------------------------------

    def _read_measurements(self):
        try:
            with open(self.measurements_path, "rb") as handle:
                return handle.read()
        except OSError:
            return None

    def _write_measurements(self, document):
        payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
        tmp = self.measurements_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp, self.measurements_path)

    def _pin_package_measurements(self):
        """Back up the current manifest and pin the package's measurements."""
        if self._backup is None:
            self._backup = self._read_measurements()
        self._write_measurements(ota.measurements_document(self.package["manifest"]))
        self.session.reload_measurements(self.measurements_path)

    def _restore_measurements(self):
        if self._backup is not None:
            with open(self.measurements_path, "wb") as handle:
                handle.write(self._backup)
        self._backup = None
        self.session.reload_measurements(self.measurements_path)

    # --- High-level flows --------------------------------------------------

    def _components(self, selection):
        if selection == "both":
            return [ota.COMPONENT_SECURE, ota.COMPONENT_NONSECURE]
        if selection in ("s", "secure"):
            return [ota.COMPONENT_SECURE]
        if selection in ("ns", "non-secure"):
            return [ota.COMPONENT_NONSECURE]
        raise OtaError("unknown component selection %r" % selection)

    def _stage(self, components):
        for component in components:
            image = self.package["images"].get(IMAGE_FOR_COMPONENT[component])
            if image is None:
                raise OtaError("package has no image for component %d" % component)
            self.start(component)
            self.write_image(component, image)
            self.finish(component)
        self.install()

    def update(self, selection="ns"):
        """Stage, install, trial and confirm; returns the new component info."""
        components = self._components(selection)
        self._stage(components)
        self.reboot()

        # The new image is running in TRIAL: pin its measurements so the gate can
        # re-open and confirm the health check.
        self._pin_package_measurements()
        self._attest()
        trials = {component: self.query(component) for component in components}
        for component, info in trials.items():
            if info["state"] != ota.STATE_TRIAL:
                raise OtaError("component %d not in TRIAL after install (%s)"
                               % (component, info["state_name"]))

        self.accept()
        self.reboot()
        self._attest()
        ready = {component: self.query(component) for component in components}
        for component, info in ready.items():
            if info["state"] != ota.STATE_READY:
                raise OtaError("component %d not READY after accept (%s)"
                               % (component, info["state_name"]))
        return {"trial": trials, "ready": ready}

    def rollback(self, selection="ns"):
        """Revert an unconfirmed trial and restore the previous manifest."""
        components = self._components(selection)
        self.reboot()  # no accept: MCUboot reverts the trial image
        self._restore_measurements()
        self._attest()
        restored = {component: self.query(component) for component in components}
        for component, info in restored.items():
            if info["state"] not in (ota.STATE_READY, ota.STATE_TRIAL):
                raise OtaError("component %d did not roll back (%s)"
                               % (component, info["state_name"]))
        return restored
