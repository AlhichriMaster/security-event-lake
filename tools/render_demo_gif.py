"""Rebuild the demo with Pillow and DejaVu Sans (regular and bold).

Run `uv run --with pillow python tools/render_demo_gif.py` or use /usr/bin/python3 with Pillow.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FONT_DIRS = (Path("/usr/share/fonts/TTF"), Path("/usr/share/fonts/truetype/dejavu"))
INK, PAPER, TEAL, MUTED = "#103c52", "#f3f7fa", "#08766f", "#436174"

SLIDES = [
    (
        "Eight rules in one cycle",
        "CloudTrail + GuardDuty → S3 → normaliser → Iceberg → DynamoDB → SNS",
        [
            ("Identity", "Root account use   /   Brute-force burst"),
            ("Location", "Impossible travel   /   Key used from new place"),
            ("API activity", "Unusual API call   /   Discovery burst"),
            ("Controls", "Logging tampering   /   GuardDuty correlation"),
        ],
        "Every 5 minutes  ·  Reconcile 24 hours of anchors with late evidence",
    ),
    (
        "Ready for measurement",
        "make readiness ENV=security-live",
        [
            ("8 / 8 rules", "All evaluated   ·   No skips or missing rules"),
            ("13 / 13 alarms", "All OK   ·   DLQ visible / in flight    0 / 0"),
            ("Daily dbt", "Succeeded   ·   Observations through 2026-12-23"),
            ("5 schedules", "All enabled   ·   36 recent sandbox events"),
        ],
        "T0   /   2026-12-24T05:13:03.975131+00:00",
    ),
    (
        "One alert reached SNS in 8.4 min",
        "make evaluate-live    /    29.89 h sample and a separate 0.72 h post-T0 check",
        [
            ("Source delay", "n=200     p50 211 s     p95 301 s"),
            ("Staging delay", "n=292     p50 514 s     p95 637 s"),
            ("Athena", "$0.52 measured   →   $12.50/month projected"),
            ("Post-T0  ·  n=1", "439 s staging + 67.8 s pipeline = 506.8 s"),
        ],
        "Smoke tests only  ·  The owner skipped the seven-day wait",
    ),
    (
        "Compacting Iceberg files",
        "Two snapshots across maintenance passes    /    One query per snapshot",
        [
            ("api_activity", "2,939 → 11 data files     −99.6%"),
            ("run_log", "5,902 → 13 data files     −99.8%"),
            ("7-day summary", "650,878 → 38,258 bytes   ·   3,310 → 758 ms"),
            ("geo_ranges", "4,323,361 rows in 24.53 s after partition pruning"),
        ],
        "Daily dbt  ·  Dimensions scanned ~805 MiB with one GeoIP date selected",
    ),
    (
        "Five Grafana panels",
        "Local Grafana    /    Athena reader workgroup    /    Read-only IAM profile",
        [
            ("Triage", "Open Alerts   →   Principal Timeline"),
            ("Geography", "Login Map   ·   Successful and failed logins"),
            ("Operations", "Detection Latency   /   Pipeline Health"),
            ("Verification", "1,563 tests passed in the pre-change baseline"),
        ],
        "Prior CI  ·  Python, Terraform, Athena rules and dbt build passed",
    ),
]


def find_font(filename: str) -> Path:
    paths = [directory / filename for directory in FONT_DIRS]
    for path in paths:
        if path.is_file():
            return path
    raise RuntimeError(f"Missing DejaVu font. Searched {', '.join(map(str, paths))}")


def render(index, title, subtitle, rows, footer):
    image = Image.new("RGB", (1200, 675), PAPER)
    draw = ImageDraw.Draw(image)

    def label(x, y, text, size, color=INK, *, bold=False, right=1148):
        filename = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
        font = ImageFont.truetype(find_font(filename), size)
        if x + draw.textlength(text, font) > right:
            raise ValueError(f"Text exceeds slide bounds: {text}")
        draw.text((x, y), text, font=font, fill=color, anchor="lm")

    draw.rectangle((0, 0, 1200, 203), fill=INK)
    label(54, 42, "SECURITY EVENT LAKE     /     AWS", 20, "#82e5cf", bold=True)
    label(1059, 42, f"0{index} / 05", 20, PAPER, bold=True)
    label(52, 103, title, 46, "white", bold=True)
    label(54, 165, subtitle, 25, PAPER)
    for number, (key, value) in enumerate(rows):
        y = 270 + number * 88
        draw.rounded_rectangle((52, y - 37, 1148, y + 37), 12, fill="white")
        draw.rounded_rectangle((68, y - 22, 74, y + 22), 3, fill=TEAL)
        label(98, y, key, 26, TEAL, bold=True, right=370)
        label(380, y, value, 26, right=1135)
    label(54, 616, footer, 24, MUTED)
    for i in range(len(SLIDES)):
        draw.rectangle((54 + 220 * i, 651, 266 + 220 * i, 657), TEAL if i < index else "#cedee6")
    return image.quantize(colors=128, method=Image.Quantize.MEDIANCUT)


def main():
    frames = [render(i, *slide) for i, slide in enumerate(SLIDES, 1)]
    frames[0].save(
        ROOT / "docs/demo.gif",
        save_all=True,
        append_images=frames[1:],
        duration=3500,
        loop=0,
        optimize=True,
    )


if __name__ == "__main__":
    main()
