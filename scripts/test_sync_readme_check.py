#!/usr/bin/env python3
"""sync_readme.py --check names every stale target, one line each, and exits 1.

The script resolves REPO_ROOT from its own location, so copying it into a temp
tree with a marked README and a site/data directory exercises the real code
without touching this repository.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "sync_readme.py"

README = "# Demo\n\n<!-- METRICS:START -->\nplaceholder\n<!-- METRICS:END -->\n\ntail\n"
BADGES = ["badge-tests.json", "badge-rules.json", "badge-status.json"]


def make_tree(tmp: Path) -> Path:
    (tmp / "scripts").mkdir()
    (tmp / "site" / "data").mkdir(parents=True)
    shutil.copy(SCRIPT, tmp / "scripts" / "sync_readme.py")
    (tmp / "README.md").write_text(README, encoding="utf-8")
    return tmp


def run(tree: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(tree / "scripts" / "sync_readme.py"), *args],
        capture_output=True,
        text=True,
        cwd=tree,
    )


def stale_lines(result: subprocess.CompletedProcess) -> list[str]:
    return [l for l in result.stderr.splitlines() if l.startswith("sync_readme: stale:")]


def main() -> int:
    failures: list[str] = []

    def expect(ok: bool, message: str) -> None:
        if not ok:
            failures.append(message)

    def fresh() -> Path:
        tree = make_tree(Path(tempfile.mkdtemp(prefix="sync_readme_")))
        generated = run(tree)
        expect(generated.returncode == 0, f"initial write failed: {generated.stderr}")
        return tree

    trees: list[Path] = []
    try:
        # Clean tree: silent success.
        tree = fresh()
        trees.append(tree)
        clean = run(tree, "--check")
        expect(clean.returncode == 0, f"clean tree exited {clean.returncode}")
        expect(clean.stdout == "" and clean.stderr == "", f"clean tree printed output: {clean.stderr!r}")

        # A write run reproduces the same bytes.
        before = {p: (tree / p).read_bytes() for p in ["README.md", *[f"site/data/{b}" for b in BADGES]]}
        run(tree)
        after = {p: (tree / p).read_bytes() for p in before}
        expect(before == after, "a second write run changed a file")

        # One badge stale: only that badge is named.
        tree = fresh()
        trees.append(tree)
        badge = tree / "site" / "data" / "badge-tests.json"
        badge.write_text(badge.read_text(encoding="utf-8").replace("passed", "passing"), encoding="utf-8")
        result = run(tree, "--check")
        lines = stale_lines(result)
        expect(result.returncode == 1, f"stale badge exited {result.returncode}")
        expect(
            lines == ["sync_readme: stale: site/data/badge-tests.json: badge JSON differs"],
            f"stale badge lines were {lines}",
        )
        expect("README.md" not in result.stderr, "stale badge named the README")
        expect(result.stderr.rstrip().splitlines()[-1].startswith("sync_readme: Run:"), "Run: line is not last")

        # A missing badge is named too.
        tree = fresh()
        trees.append(tree)
        (tree / "site" / "data" / "badge-status.json").unlink()
        result = run(tree, "--check")
        expect(result.returncode == 1, f"missing badge exited {result.returncode}")
        expect(
            stale_lines(result) == ["sync_readme: stale: site/data/badge-status.json: badge JSON is missing"],
            f"missing badge lines were {stale_lines(result)}",
        )

        # README block stale: only the README is named.
        tree = fresh()
        trees.append(tree)
        readme = tree / "README.md"
        readme.write_text(readme.read_text(encoding="utf-8").replace("passing", "failing"), encoding="utf-8")
        result = run(tree, "--check")
        expect(result.returncode == 1, f"stale README exited {result.returncode}")
        expect(
            stale_lines(result) == ["sync_readme: stale: README.md: metrics block differs"],
            f"stale README lines were {stale_lines(result)}",
        )
        expect("site/data" not in result.stderr, "stale README named a badge")

        # Both stale: two lines, still exit 1, and --check never writes.
        tree = fresh()
        trees.append(tree)
        badge = tree / "site" / "data" / "badge-tests.json"
        readme = tree / "README.md"
        badge.write_text(badge.read_text(encoding="utf-8").replace("passed", "passing"), encoding="utf-8")
        readme.write_text(readme.read_text(encoding="utf-8").replace("passing", "failing"), encoding="utf-8")
        snapshot = (badge.read_bytes(), readme.read_bytes())
        result = run(tree, "--check")
        expect(result.returncode == 1, f"both stale exited {result.returncode}")
        expect(
            sorted(stale_lines(result))
            == [
                "sync_readme: stale: README.md: metrics block differs",
                "sync_readme: stale: site/data/badge-tests.json: badge JSON differs",
            ],
            f"both stale lines were {stale_lines(result)}",
        )
        expect((badge.read_bytes(), readme.read_bytes()) == snapshot, "--check modified a file")
    finally:
        for tree in trees:
            shutil.rmtree(tree, ignore_errors=True)

    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("sync_readme --check names stale targets: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
