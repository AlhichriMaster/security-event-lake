"""Validate public Week 5 artifacts without AWS, Grafana or Pillow in CI."""

import re
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
README = (ROOT / "README.md").read_text()
ADRS = DOCS / "adr"


def test_accepted_decisions():
    decisions = sorted(ADRS.glob("[0-9]*.md"))
    assert [path.name[:4] for path in decisions] == [f"{i:04}" for i in range(1, 6)]
    assert not (ADRS / ".gitkeep").exists()
    reviews = list((DOCS / "reviews").glob("*.md"))
    assert len(reviews) >= 2
    for path in decisions:
        assert path.name in (ADRS / "README.md").read_text()
        assert path.name in README
        body = path.read_text()
        for term in (
            "Accepted",
            "2026-12-06",
            "2026-12-24",
            "Context",
            "Decision",
            "Rejected Alternatives",
            "Consequences",
            "Deliberate Limits",
        ):
            assert term in body
        for review in reviews:
            assert review.name in body


def test_docs_and_gate():
    assert (DOCS / "data-sources.md").stat().st_size
    dictionary = (DOCS / "data-dictionary.md").read_text()
    assert dictionary.startswith("# Security Event Lake Data Dictionary")
    rules = dictionary.split("### Rules shipped")[1].split("\n## ")[0]
    assert {p.stem for p in (ROOT / "detections/rules").glob("*.yaml")} == set(
        re.findall(r"^\| `(\w+)` v1", rules, re.M)
    )
    gate = (DOCS / "gate-checklist.md").read_text()
    assert len(re.findall(r"^\| [1-9] \|", gate, re.M)) == 9
    assert "## Resume Bullet" in gate
    assert gate.count("Skipped by owner decision (partial measured data provided)") == 2
    assert "Skipped by owner decision" in README
    diagram = ET.parse(DOCS / "architecture.svg").getroot()  # noqa: S314
    assert diagram.tag == "{http://www.w3.org/2000/svg}svg"
    assert diagram.attrib["viewBox"] == "0 0 1280 720"


def test_demo_gif():
    # Traverse GIF blocks so compressed pixel bytes cannot masquerade as frame markers.
    data = (DOCS / "demo.gif").read_bytes()
    assert len(data) < 800_000
    stream = BytesIO(data)
    assert stream.read(6) == b"GIF89a"
    assert int.from_bytes(stream.read(2), "little") == 1200
    assert int.from_bytes(stream.read(2), "little") == 675

    def palette(packed):
        if packed & 128:
            stream.read(3 * (2 << (packed & 7)))

    packed = stream.read(3)[0]
    palette(packed)
    frames = 0
    delay = None
    loop = None
    while (marker := stream.read(1)) != b";":
        if marker == b"!":
            label = stream.read(1)
        else:
            assert marker == b","
            palette(stream.read(9)[8])
            assert 2 <= stream.read(1)[0] <= 8
            assert delay == 350
            frames += 1
            delay = None
            label = None
        blocks = []
        while size := stream.read(1)[0]:
            blocks.append(stream.read(size))
        assert blocks
        if label == b"\xf9":
            delay = int.from_bytes(blocks[0][1:3], "little")
        elif label == b"\xff" and blocks[0] == b"NETSCAPE2.0":
            loop = int.from_bytes(blocks[1][1:], "little")
    assert frames == 5 and loop == 0
    assert not stream.read()


def test_readme_order_and_limits():
    assert re.findall("^## (.+)$", README, re.M) == [
        "Problem",
        "Architecture",
        "Demo",
        "Data model",
        "The hard part and how we solved it",
        "Measured results",
        "Tradeoffs",
        "Getting started",
    ]
    for asset in ("architecture.svg", "demo.gif"):
        assert re.search(r"!\[[^\]]+\]\(docs/" + re.escape(asset) + r"\)", README)
    assert "Amazon Security Lake" in README
    limits = README.split("### Seven deliberate limits")[1].split("### What next")[0].lower()
    for term in (
        "24-hour detection horizon",
        "ipv6",
        "under 500 km",
        "exact access-key match",
        "known while the event was inside the horizon",
        "at least once",
        "flaws.cloud",
    ):
        assert term in limits


def test_relative_links():
    for path in [
        ROOT / "README.md",
        *ADRS.glob("*.md"),
        DOCS / "gate-checklist.md",
        DOCS / "data-sources.md",
        ROOT / "dashboards/grafana/README.md",
    ]:
        for target in re.findall(r"\]\(([^)]+)\)", path.read_text()):
            url = urlsplit(target)
            if not url.scheme and url.path:
                assert (path.parent / unquote(url.path)).exists(), (path, target)


def test_public_artifact_privacy():
    paths = [
        ROOT / "README.md",
        DOCS / "architecture.svg",
        DOCS / "gate-checklist.md",
        DOCS / "data-dictionary.md",
        DOCS / "plan.md",
        DOCS / "data-sources.md",
        *ADRS.glob("*.md"),
        *(ROOT / "dashboards/grafana").rglob("*"),
        DOCS / "measurements/week2-security-live-24h.json",
        ROOT / "tools/render_demo_gif.py",
        ROOT / "tools/grafana_config.py",
        ROOT / "tests/test_capture_replay.py",
        ROOT / "tests/test_synthetic_logins.py",
        ROOT / "tests/test_grafana_dashboards.py",
        ROOT / "tests/test_docs_gate.py",
        ROOT / "Makefile",
        ROOT / ".gitignore",
    ]
    private = re.compile(
        r"(?<!\d)\d{12}(?!\d)|arn:aws[:]|sec-(?:live|replay)-[\w-]+-[a-f0-9]{8}|"
        r"[\w.%+-]+@[\w.-]+\.[a-z]{2,}",
        re.I,
    )
    for path in paths:
        if path.is_file() and path.name != ".env":
            assert not private.search(path.read_text()), path
