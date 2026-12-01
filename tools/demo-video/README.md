# TrustECU demo video recorder

This directory contains the **presentation-only** tooling used to record the
B08 demo video. It is not part of the firmware build, the host application or
CI, and it has no runtime dependencies on the project.

## Install (no root)

```bash
python3 -m venv /tmp/opencode/video-venv
/tmp/opencode/video-venv/bin/pip install -r tools/demo-video/requirements.txt
PLAYWRIGHT_BROWSERS_PATH=/tmp/opencode/pw-browsers \
  /tmp/opencode/video-venv/bin/playwright install chromium
```

## Run

Start the demo first:

```bash
make demo
```

Then record:

```bash
/tmp/opencode/video-venv/bin/python tools/demo-video/record_demo.py \
  --url http://127.0.0.1:8000 \
  --out artifacts/demo/trustecu-demo-b08.mp4
```

The recorder uses the real dashboard and the real QEMU device. It does not
fabricate results. Run `make attack` before recording so the batch report panel
is populated.

## Output

- `artifacts/demo/trustecu-demo-b08.mp4` (H.264, 1600x900, 3-5 minutes)
- `artifacts/demo/trustecu-demo-b08.srt` (English subtitles)
- `artifacts/demo/trustecu-demo-b08.timeline.json` (scene timings)
- SHA-256 printed on completion

## Notes

- No audio is recorded. Add a voice track later if desired.
- The recorder stops on the first failed action and keeps the partial take.
- Subtitles are burned into the video; the SRT is also written separately.