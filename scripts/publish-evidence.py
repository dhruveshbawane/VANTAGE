#!/usr/bin/env python3
"""Make public copies of private Kibana pictures: cut out the alert panel or the event table, cover identifiers, list the visible text.

usage: publish-evidence.py ORIGINALS_DIRECTORY [NAME ...]
The originals are only read. The visible text of each public picture goes to docs/evidence-text.json, so check-public-repo.py checks it like any other text.
"""
import importlib.util, json, pathlib, re, shutil, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCALE, EDGE = 1.5, 8
spec = importlib.util.spec_from_file_location("capture", ROOT / "scripts/capture-evidence.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)

# Never needed to understand an event: machine GUIDs, account SIDs, hardware addresses, long random IDs.
COVER = re.compile(r"\{?[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?|S-1-5-21-[\d-]+|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|\b[0-9a-f]{40,64}\b")

def area(name, info):
    """Returns x, y, width, height in page units."""
    a, words = info["areas"], info["words"]
    if name.endswith("-alert"):
        x, right = a["euiFlyoutBodyOverflow"][0], a["euiFlyoutBodyOverflow"][0] + a["euiFlyoutBodyOverflow"][2]
        top = min(w[1] for w in words if w[0] >= x and w[1] > a["euiFlyoutCloseButton"][1] + a["euiFlyoutCloseButton"][3])
        fields = a["securitySolutionFlyoutHighlightedFieldsDetails"]
        body = a["euiFlyoutBodyOverflow"]
        if fields[1] + fields[3] + EDGE > body[1] + body[3]:
            sys.exit(f"{name}: the window was too low, the last rows are covered; capture it again with a larger height")
        return [x, top - EDGE, right - x, fields[1] + fields[3] + EDGE - top + EDGE]
    table = a["discoverDocTable"]
    end = min([w[1] for w in words if w[4].startswith("Rows per page")] + [table[1] + table[3]])  # leave out the page controls
    bottom = max(w[1] + w[3] for w in words if w[0] >= table[0] and table[1] <= w[1] and w[1] + w[3] <= end)
    return [table[0], table[1], table[2], bottom + EDGE - table[1]]

def main():
    source = pathlib.Path(sys.argv[1])
    names = sys.argv[2:] or sorted(p.stem for p in source.glob("*.png"))
    texts = ROOT / "docs/evidence-text.json"
    known = json.loads(texts.read_text()) if texts.exists() else {}
    jobs = []
    for name in names:
        info = json.loads((source / f"{name}.json").read_text())
        x, y, w, h = area(name, info)
        inside = [t for t in info["words"] if t[0] + t[2] > x and t[0] < x + w and t[1] + t[3] > y and t[1] < y + h]
        masks = [t[:4] for t in inside if COVER.search(t[4])]
        grow = lambda b: [round(v * SCALE) for v in b]
        jobs.append({"source": f"{name}.png", "name": f"{name}.png", "crop": grow([x, y, w, h]), "masks": [grow(m) for m in masks]})
        seen = []
        for t in inside:
            if not COVER.search(t[4]) and (not seen or seen[-1] != t[4]):
                seen.append(t[4])
        known[f"{name}.png"] = {"covered": len(masks), "text": seen}
        print(f"{name}: {round(w * SCALE)}x{round(h * SCALE)}, {len(masks)} covered, {len(seen)} texts")
    with tempfile.TemporaryDirectory() as folder:
        work = pathlib.Path(folder)
        work.chmod(0o777)
        (work / "in").mkdir()
        (work / "out").mkdir()
        (work / "out").chmod(0o777)
        for name in names:
            shutil.copyfile(source / f"{name}.png", work / "in" / f"{name}.png")
        (work / "jobs.json").write_text(json.dumps(jobs))
        if capture.container(work, "publish"):
            sys.exit("no pictures written")
        for name in names:
            shutil.copyfile(work / "out" / f"{name}.png", ROOT / f"docs/screenshots/{name}.png")
    texts.write_text(json.dumps(dict(sorted(known.items())), indent=1, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()
