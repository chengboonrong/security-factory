"""CI checks: `links` (relative Markdown links resolve) and `archive` (latest zip matches docs).
Run from the repo root: python3 .github/ci_checks.py links|archive"""
import re, sys, zipfile
from pathlib import Path

ROOT = Path.cwd()
DOCS = ["HANDOFF.md", "RESEARCH_TRACKER.md", "CHANGELOG.md"]
LINK = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)|^\s*\[[^\]]+\]:\s*<?(\S+?)>?(?:\s|$)", re.M)


def md_files():
    return sorted(p for p in ROOT.rglob("*.md") if ".git" not in p.parts)


def broken_links(path):
    text = re.sub(r"^(```|~~~).*?^\1", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)
    text = re.sub(r"`[^`\n]*`", "", text)  # inline code is not a link
    for m in LINK.finditer(text):
        target = (m.group(1) or m.group(2)).split("#")[0].split("?")[0]
        if not target or re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("//"):
            continue  # anchor-only, or external (http:, mailto:, ...): never fetched
        resolved = (ROOT / target.lstrip("/")) if target.startswith("/") else (path.parent / target)
        if not resolved.resolve().is_relative_to(ROOT) or not resolved.exists():
            yield target


def check_links():
    bad = [f"{p.relative_to(ROOT)}: {t}" for p in md_files() for t in broken_links(p)]
    print("\n".join(bad) or f"links ok ({len(md_files())} Markdown files)")
    return not bad


def version(p):
    return tuple(int(x) for x in re.search(r"-v([\d.]+)\.zip$", p.name).group(1).split("."))


def check_archive():
    zips = sorted(ROOT.glob("archive/security-factory-v*.zip"), key=version)
    if not zips:
        print("no archive/security-factory-v*.zip found")
        return False
    latest = zips[-1]
    with zipfile.ZipFile(latest) as z:
        if (bad := z.testzip()) is not None:
            print(f"{latest.name}: corrupt member {bad}")
            return False
        files = {i.filename: z.read(i) for i in z.infolist() if not i.is_dir()}
    tops = {n.split("/", 1)[0] for n in files}
    if len(tops) == 1 and all("/" in n for n in files):  # strip a single wrapper dir
        files = {n.split("/", 1)[1]: b for n, b in files.items()}
    expected = {d: (ROOT / d).read_bytes() for d in DOCS}
    expected |= {str(p.relative_to(ROOT)): p.read_bytes() for p in sorted((ROOT / "research").rglob("*")) if p.is_file()}
    errors = [f"missing from zip: {n}" for n in expected if n not in files]
    errors += [f"not in repo: {n}" for n in files if n not in expected]
    errors += [f"differs from repo: {n}" for n in expected if n in files and files[n] != expected[n]]
    print("\n".join(errors) or f"{latest.name} ok ({len(files)} files match)")
    return not errors


if __name__ == "__main__":
    sys.exit(0 if {"links": check_links, "archive": check_archive}[sys.argv[1]]() else 1)
