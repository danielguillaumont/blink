# Blink 1.0: visual comparison (`blink compare`)

Blink started as a local-first image comparison toolkit, and it still is one. The engine now
also powers the visual detector, and `blink compare` keeps its 1.0 behaviour, pinned by a
byte-for-byte golden test.

```bash
python -m pip install .
blink compare before.png after.png --fail-above 2          # exit 1 if more than 2% changed
blink compare before.png after.png --output-dir evidence   # overlay.png, heatmap.png, report.json
blink compare before.png after.png --json
python -m pip install ".[ui]" && python -m streamlit run app.py   # the visual workspace
```

```python
from blink_visual import analyze, difference_overlay, heatmap, load_rgb

result = analyze("before.png", "after.png", threshold=15)
print(result.pixels.changed_percentage, result.ssim)
difference_overlay(load_rgb("after.png"), result).save("overlay.png")
```

A pixel counts as changed when its largest RGB-channel difference is greater than the
threshold (0–255; CLI default 15). SSIM and connected change regions are reported alongside.
Inputs are equal-sized PNG or JPEG images, processed locally, never resized. For `compare`,
exit code `1` means the changed percentage exceeded `--fail-above`.

![Blink workspace showing original and modified synthetic dashboards, metrics and comparison controls](assets/workspace.png)
