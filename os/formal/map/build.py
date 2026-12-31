"""Regenerate the offline map after checking the actual evidence."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from zipfile import ZipFile

here = Path(__file__).resolve().parent
root = here.parents[2]
formal = root / "os/formal"
dur = formal / "durability"


def run(cmd, cwd=root, failure=None):
    p = subprocess.run(cmd, cwd=cwd, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    if (failure and (not p.returncode or failure not in p.stdout)) or (not failure and p.returncode):
        raise SystemExit(p.stdout)
    return p.stdout


jar = os.environ.get("TLA2TOOLS_JAR")
if not jar:
    jars = sorted(Path.home().glob(".vscode/extensions/tlaplus.vscode-ide-*/tools/tla2tools.jar"))
    if not jars:
        raise SystemExit("Set TLA2TOOLS_JAR to the TLC jar.")
    jar = str(jars[-1])
verus = os.environ.get("VERUS") or shutil.which("verus") or str(Path.home() / "bin/verus/verus")
reports = {}
# Quint 0.29 prints TLA+ on stdout. Its --out option emits JSON instead.
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    compiled = run(["quint", "compile", str(dur / "Durability.qnt"),
                    "--target", "tlaplus", "--verbosity=0"], work)
    (work / "Durability.tla").write_text(compiled)
    # The generated module imports these two operators' libraries from Apalache.
    default = Path.home() / ".quint/apalache-dist-0.50.3/apalache/lib/apalache.jar"
    with ZipFile(os.environ.get("APALACHE_JAR", default)) as lib:
        for name in ("Apalache.tla", "Variants.tla"):
            (work / name).write_bytes(lib.read("tla2sany/StandardModules/" + name))
    for config, failure in [("Durability", None), ("UploadOnly", "Invariant oneLossSafe is violated")]:
        shutil.copy(dur / (config + ".cfg"), work)
        log = run(["java", "-XX:+UseParallelGC", "-cp", str(Path(jar).resolve()), "tlc2.TLC",
                   "-noGenerateSpecTE", "-config", config + ".cfg", "Durability"], work, failure)
        reports[config] = '\n'.join(line for line in log.splitlines() if line.startswith(
            ('TLC2 Version', 'Model checking completed', 'Error: Invariant', 'State ', '/\\'))
            or "distinct states found" in line)
reports["Verus"] = run([verus, "--no-cheating", "--no-external-by-default", "--crate-type",
                       "lib", "os/formal/block_endpoint.rs"]).strip()
reports["Lean"] = run(["lean", "+leanprover/lean4:v4.36.0", "os/formal/Endpoint.lean"]).strip()
files = [dur / f for f in ("Durability.qnt", "Durability.cfg", "UploadOnly.cfg")]
files += [formal / "block_endpoint.rs", root / "os/crates/alakir-kernel/src/proc/ipc/endpoint.rs",
          root / "os/crates/alakir-syscall/src/badges.rs", formal / "Endpoint.lean"]
bundle = {f.name: f.read_text() for f in files}
bundle.update(reports)
html = (here / "page.html").read_text()
for name in ["map.css", "contracts.js", "app.js"]:
    html = html.replace("%%" + name + "%%", (here / name).read_text())
html = html.replace("%%sources%%", json.dumps(bundle).replace("<", "\\u003c"))
(formal / "index.html").write_text(html)
print(*reports.values(), sep="\n")
