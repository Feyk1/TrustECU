"""Append-only JSON event log for host-side actions (B03)."""

import json
import os
import time


class EventLog:
    def __init__(self, path=None):
        self.path = path
        if path:
            directory = os.path.dirname(path)
            if directory:
                os.makedirs(directory, exist_ok=True)

    def write(self, source, event, result, detail=None):
        entry = {
            "v": 1,
            "ts": round(time.time(), 3),
            "source": source,
            "event": event,
            "result": result,
            "detail": detail or {},
        }
        if self.path:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, separators=(",", ":")) + "\n")
        return entry
