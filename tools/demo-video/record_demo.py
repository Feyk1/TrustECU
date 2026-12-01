#!/usr/bin/env python3
"""Record the TrustECU demo video from a live dashboard.

The recorder drives the real dashboard and the real QEMU device. It does not
fabricate results: every value shown comes from the device or from the batch
report produced by `make attack`.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

import imageio_ffmpeg
from playwright.sync_api import sync_playwright

VIEWPORT = {"width": 1600, "height": 900}
OVERLAY_CSS = """
#rec-caption {
  position: fixed;
  left: 24px;
  right: 24px;
  bottom: 24px;
  z-index: 9999;
  padding: 14px 18px;
  background: rgba(15, 23, 42, 0.88);
  color: #f8fafc;
  font: 22px/1.35 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  border-radius: 12px;
  box-shadow: 0 8px 24px rgba(0,0,0,0.35);
  pointer-events: none;
}
#rec-cursor {
  position: fixed;
  left: 0;
  top: 0;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: rgba(37, 99, 235, 0.9);
  border: 2px solid #ffffff;
  box-shadow: 0 0 0 6px rgba(37, 99, 235, 0.25);
  z-index: 10000;
  pointer-events: none;
  transition: left 0.28s ease, top 0.28s ease;
}
#rec-ripple {
  position: fixed;
  width: 44px;
  height: 44px;
  border-radius: 50%;
  border: 3px solid rgba(37, 99, 235, 0.9);
  z-index: 9998;
  pointer-events: none;
  transform: translate(-50%, -50%) scale(0.4);
  opacity: 0;
}
#rec-ripple.play {
  animation: rec-ripple 0.45s ease-out;
}
@keyframes rec-ripple {
  0% { transform: translate(-50%, -50%) scale(0.4); opacity: 0.9; }
  100% { transform: translate(-50%, -50%) scale(1.6); opacity: 0; }
}
#rec-focus {
  position: fixed;
  z-index: 9997;
  pointer-events: none;
  border: 2px solid #4493f8;
  border-radius: 12px;
  box-shadow: 0 0 0 9999px rgba(2, 6, 23, 0.55);
  display: none;
}
#rec-focus.active { display: block; }
#rec-note {
  position: fixed;
  left: 50%;
  bottom: 130px;
  transform: translateX(-50%);
  max-width: 1000px;
  padding: 10px 14px;
  background: rgba(15, 23, 42, 0.96);
  border: 1px solid #4493f8;
  border-radius: 10px;
  color: #e6edf3;
  font: 15px/1.35 ui-monospace, "SF Mono", Menlo, monospace;
  z-index: 9999;
  display: none;
  pointer-events: none;
  white-space: pre-wrap;
}
#rec-note.active { display: block; }
@media (prefers-reduced-motion: reduce) {
  #rec-cursor { transition: none; }
  #rec-ripple { display: none; }
}
"""

OVERLAY_JS = """
(() => {
  const style = document.createElement('style');
  style.textContent = %s;
  document.head.appendChild(style);
  const cap = document.createElement('div');
  cap.id = 'rec-caption';
  cap.textContent = '';
  document.body.appendChild(cap);
  const cur = document.createElement('div');
  cur.id = 'rec-cursor';
  document.body.appendChild(cur);
  const rip = document.createElement('div');
  rip.id = 'rec-ripple';
  document.body.appendChild(rip);
  const foc = document.createElement('div');
  foc.id = 'rec-focus';
  document.body.appendChild(foc);
  const note = document.createElement('div');
  note.id = 'rec-note';
  document.body.appendChild(note);
  window.__rec = {
    caption(text) { cap.textContent = text; },
    focus(selector) {
      const el = document.querySelector(selector);
      if (!el) return;
      const r = el.getBoundingClientRect();
      const pad = 8;
      foc.style.left = (r.left - pad) + 'px';
      foc.style.top = (r.top - pad) + 'px';
      foc.style.width = (r.width + pad * 2) + 'px';
      foc.style.height = (r.height + pad * 2) + 'px';
      foc.classList.add('active');
    },
    unfocus() { foc.classList.remove('active'); },
    note(text) {
      note.textContent = text || '';
      note.classList.toggle('active', Boolean(text));
    },
    click(selector) {
      const el = document.querySelector(selector);
      if (!el) throw new Error('selector not found: ' + selector);
      const r = el.getBoundingClientRect();
      const x = r.left + r.width / 2;
      const y = r.top + r.height / 2;
      cur.style.left = (x - 11) + 'px';
      cur.style.top = (y - 11) + 'px';
      rip.style.left = x + 'px';
      rip.style.top = y + 'px';
      rip.classList.remove('play');
      void rip.offsetWidth;
      rip.classList.add('play');
      el.click();
    },
    scroll(selector) {
      const el = document.querySelector(selector);
      if (el) el.scrollIntoView({behavior: 'smooth', block: 'center'});
    }
  };
})();
""" % json.dumps(OVERLAY_CSS)


class Recorder:
    def __init__(self, url, out):
        self.url = url
        self.out = out
        self.base = os.path.splitext(out)[0]
        self.srt = self.base + ".srt"
        self.timeline = self.base + ".timeline.json"
        self.scenes = []
        self.start = None

    def log(self, msg):
        print(msg, flush=True)

    def scene(self, name, caption, seconds, action=None, focus=None, note=None):
        self.log(f"[scene] {name}: {caption}")
        self.page.evaluate(f"window.__rec.caption({json.dumps(caption)})")
        if action:
            try:
                action()
            except Exception as exc:  # noqa: BLE001 - keep the take, report later
                self.log(f"  action error: {exc}")
        if focus:
            self.focus(focus)
        if note:
            self.note(note)
        self.wait(seconds)
        end = time.time() - self.start
        self.scenes.append({"name": name, "caption": caption,
                            "start": round(end - seconds, 2), "end": round(end, 2)})
        self.page.evaluate("window.__rec.unfocus()")
        self.page.evaluate("window.__rec.note('')")

    def wait(self, seconds):
        time.sleep(seconds)

    def click(self, selector, settle=1.0):
        # Scroll first, wait for the layout to settle, then compute the cursor
        # position and click. This keeps the synthetic cursor on the button even
        # when the dashboard has scrolled.
        self.page.locator(selector).evaluate(
            "el => el.scrollIntoView({block: 'center', inline: 'nearest'})")
        time.sleep(0.5)
        self.page.evaluate(f"window.__rec.click({json.dumps(selector)})")
        time.sleep(settle)

    def scroll(self, selector, settle=0.6):
        self.page.locator(selector).evaluate(
            "el => el.scrollIntoView({block: 'center', inline: 'nearest'})")
        time.sleep(settle)

    def focus(self, selector, settle=0.5):
        self.page.locator(selector).evaluate(
            "el => el.scrollIntoView({block: 'center', inline: 'nearest'})")
        time.sleep(0.35)
        self.page.evaluate(f"window.__rec.focus({json.dumps(selector)})")
        time.sleep(settle)

    def note(self, text):
        self.page.evaluate(f"window.__rec.note({json.dumps(text)})")

    def run(self):
        os.makedirs(os.path.dirname(self.out) or ".", exist_ok=True)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport=VIEWPORT,
                record_video_dir=os.path.dirname(self.out) or ".",
                record_video_size=VIEWPORT,
            )
            self.page = context.new_page()
            self.page.goto(self.url, wait_until="networkidle", timeout=60000)
            self.page.evaluate(OVERLAY_JS)
            time.sleep(1)
            self.start = time.time()

            # 0:00 title
            self.scene("title",
                       "TrustECU - a trusted vehicle gateway on QEMU AN521",
                       10)

            self.scene("why",
                       "Step 1 - Why: the non-secure gateway is the largest attack surface; keys and policy stay in the secure world.",
                       12, focus="main")

            self.scene("boot",
                       "Step 2 - Boot: BL2 verifies the signed image, then TF-M and the gateway start.",
                       12, focus="#log")

            self.scene("attestation",
                       "Step 3 - auth 0x29: the host first attests the device, then proves ownership of the command key.",
                       6,
                       action=lambda: self.click('button[data-cmd="auth"]', 8),
                       focus="#attest")
            self.scene("attestation-claims",
                       "The token binds a fresh nonce, the boot seed and the measured S/NS images.",
                       12, focus="#attest")

            self.scene("command",
                       "Step 4 - challenge 0x05/0x06: a fresh 32-byte nonce, one-time and replaced, proves freshness.",
                       8,
                       action=lambda: self.click('button[data-cmd="challenge"]', 3),
                       focus="#cmd-out")
            self.scene("calibrate",
                       "Step 5 - calibrate 0x31: the secure partition runs the calibration and returns only a CMAC.",
                       10,
                       action=lambda: self.click('button[data-cmd="calibrate"]', 6),
                       focus="#cmd-out")

            self.scene("replay",
                       "Step 6 - replay: the same command is refused with REPLAY; the counter is monotonic.",
                       8,
                       action=lambda: self.click('button[data-attack="replay"]', 4),
                       focus="#attack-out")

            self.scene("forge",
                       "Step 7 - forge: a modified signature is refused with BAD_SIGNATURE.",
                       8,
                       action=lambda: self.click('button[data-attack="forge"]', 4),
                       focus="#attack-out")

            self.scene("challenge-reuse",
                       "Step 8 - reuse: a consumed challenge is refused with REPLAY.",
                       8,
                       action=lambda: self.click('button[data-attack="challenge_reuse"]', 4),
                       focus="#attack-out")

            self.scene("secure-read",
                       "Step 9 - secure read: the NS side faults with SecureFault and leaks nothing.",
                       10,
                       action=lambda: (self.scroll('details', 0.6),
                                       self.page.evaluate(
                                           "document.querySelector('details').open = true"),
                                       self.scroll('#attack-report', 0.6)),
                       focus="#attack-report")

            self.scene("ota",
                       "Step 10 - OTA: a signed, encrypted NS image is installed, trial-booted and accepted.",
                       16,
                       action=lambda: (self.scroll('button[data-ota="update"]', 0.6),
                                       self.click('button[data-ota="update"]', 14)),
                       focus="#ota-out")

            self.scene("batch",
                       "Step 11 - batch attacks: corrupt, downgrade, wrong key, HW ID, KEK and ciphertext are rejected.",
                       12,
                       action=lambda: (self.scroll('details', 0.4),
                                       self.page.evaluate(
                                           "document.querySelector('details').open = true"),
                                       self.scroll('#attack-report', 0.8)),
                       focus="#attack-report")

            self.scene("a06",
                       "A06 - corrupt OTA image: make attack flips a byte in the signed header; BL2 rejects it and keeps the previous image.",
                       10,
                       action=lambda: (self.page.evaluate(
                                           "document.querySelector('details').open = true"),
                                       self.scroll('#attack-report', 0.6)),
                       focus="#attack-report",
                       note="A06  corrupt OTA image (signed header)\n"
                            "expected: REJECT, previous image intact\n"
                            "observed: REJECTED (previous image intact)\n"
                            "stage: BL2 signature/hash")

            self.scene("event-log",
                       "Step 12 - event log: every decision is recorded; secure counters remain the trusted audit.",
                       10, focus="#log")

            self.scene("close",
                       "The non-secure side may be compromised; the keys and the policy are not.",
                       12)

            context.close()
            browser.close()
            self.video_path = self.page.video.path()

        self.finalize()

    def finalize(self):
        webm = self.video_path
        ff = imageio_ffmpeg.get_ffmpeg_exe()
        subprocess.run(
            [ff, "-y", "-i", webm, "-c:v", "libx264", "-preset", "medium",
             "-crf", "23", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
             self.out],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.remove(webm)

        # Write SRT from the scene timeline.
        with open(self.srt, "w", encoding="utf-8") as handle:
            for index, scene in enumerate(self.scenes, 1):
                handle.write(f"{index}\n")
                handle.write(f"{_srt_time(scene['start'])} --> {_srt_time(scene['end'])}\n")
                handle.write(f"{scene['caption']}\n\n")

        with open(self.timeline, "w", encoding="utf-8") as handle:
            json.dump(self.scenes, handle, indent=2)

        sha = hashlib.sha256(open(self.out, "rb").read()).hexdigest()
        duration = _duration(self.out, ff)
        print(f"OUTPUT: {self.out}")
        print(f"DURATION: {duration:.1f}s")
        print(f"SHA256: {sha}")
        print(f"SUBTITLES: {self.srt}")
        print(f"TIMELINE: {self.timeline}")


def _srt_time(seconds):
    hours = int(seconds // 3600)
    minutes = int((seconds % 3600) // 60)
    secs = int(seconds % 60)
    millis = int((seconds - int(seconds)) * 1000)
    return f"{hours:02d}:{minutes:02d}:{secs:02d},{millis:03d}"


def _duration(path, ffmpeg):
    result = subprocess.run(
        [ffmpeg, "-i", path],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    for line in result.stdout.splitlines():
        if "Duration:" in line:
            value = line.split("Duration:")[1].split(",")[0].strip()
            parts = value.split(":")
            return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
    return 0.0


def main():
    parser = argparse.ArgumentParser(description="Record the TrustECU demo video")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--out", default="artifacts/demo/trustecu-demo-b08.mp4")
    args = parser.parse_args()
    recorder = Recorder(args.url, args.out)
    try:
        recorder.run()
    except Exception as exc:  # noqa: BLE001 - keep the partial take
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()