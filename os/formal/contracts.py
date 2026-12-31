#!/usr/bin/env python3
"""Browse and check the AlakirOS Quint contracts (Python 3.11+)."""
import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from graphlib import TopologicalSorter
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(crates):
    require(crates, "empty registry")
    graph = TopologicalSorter()
    for name, c in crates.items():
        require(re.fullmatch(r"[a-z][a-z0-9_-]*", name), f"invalid crate {name}")
        require(set(c) <= {"model", "kind", "assumes", "provides"}, f"{name}: unknown field")
        require(c["kind"] in ("external", "planned", "crate"), f"{name}: invalid kind")
        if c["kind"] == "crate":
            manifest = ROOT.parent / "crates" / name / "Cargo.toml"
            require(tomllib.loads(manifest.read_text())["package"]["name"] == name, name)
        require(isinstance(c["assumes"], list), f"{name}: expected assumptions list")
        graph.add(name)
        for ref in c["assumes"]:
            owner, _, key = ref.partition(".")
            require(key in crates.get(owner, {}).get("provides", {}), f"{name}: unknown {ref}")
            graph.add(name, owner)
        require(c["provides"], f"{name}: no guarantees")
        for key, p in c["provides"].items():
            ref = f"{name}.{key}"
            require(key and "." not in key and isinstance(p["claim"], str) and p["claim"].strip(),
                    f"{ref}: invalid property")
            if set(p) == {"claim", "open"} and p["open"] is True:
                continue
            require(set(p) == {"claim", "checks"} and isinstance(p["checks"], list)
                    and p["checks"] and all(isinstance(x, str) for x in p["checks"]),
                    f"{ref}: expected checks or open = true")
            model = ROOT / c["model"]
            require(model.suffix == ".qnt" and model.is_file(), f"{ref}: missing {model}")
    return list(graph.static_order())


def describe(crates, ref):
    name, key = ref.split(".")
    c = crates[name]
    p = c["provides"][key]
    evidence = "OPEN" if p.get("open") else f'{c["model"]}::{", ".join(p["checks"])}'
    return f'{ref}  {p["claim"]}  [{evidence}]'


def run(work, *args):
    proc = subprocess.run(args, cwd=work, text=True, capture_output=True)
    if proc.returncode:
        raise ValueError(proc.stdout + proc.stderr)
    return proc.stdout


def properties(work, name, c):
    model = ROOT / c["model"]
    ir = work / "types.json"
    run(work, "quint", "typecheck", model, "--out", ir)
    data = json.loads(ir.read_text())
    module = next((m for m in data["modules"] if m["name"] == model.stem), None)
    require(module, f"{model}: expected module {model.stem}")
    checks = {"val": [], "temporal": []}
    for key, p in c["provides"].items():
        for check in p.get("checks", []):
            decl = next((d for d in module["declarations"] if d.get("name") == check), None)
            require(decl and decl.get("qualifier") in checks
                    and data["types"][str(decl["id"])]["type"]["kind"] == "bool",
                    f"{name}.{key}: expected Boolean val or temporal {model.stem}::{check}")
            names = checks[decl["qualifier"]]
            if check not in names:
                names.append(check)
    return checks


def verify(work, model, checks):
    tla = run(work, "quint", "compile", model, "--target", "tlaplus", "--verbosity=0")
    (work / f"{model.stem}.tla").write_text(tla)
    cfg = "INIT init\nNEXT step\n"
    for kind, directive in [("val", "INVARIANT"), ("temporal", "PROPERTY")]:
        if checks[kind]:
            cfg += directive + " " + " ".join(checks[kind]) + "\n"
    (work / f"{model.stem}.cfg").write_text(cfg)
    default = Path.home() / ".quint/apalache-dist-0.50.3/apalache/lib/apalache.jar"
    with ZipFile(os.getenv("APALACHE_JAR", default)) as jar:
        for lib in ("Apalache.tla", "Variants.tla"):
            (work / lib).write_bytes(jar.read("tla2sany/StandardModules/" + lib))
    jars = sorted(Path.home().glob(".vscode/extensions/tlaplus.vscode-ide-*/tools/tla2tools.jar"))
    tlc = os.getenv("TLA2TOOLS_JAR") or (jars and jars[-1])
    require(tlc, "set TLA2TOOLS_JAR to the TLC jar")
    log = run(work, "java", "-XX:+UseParallelGC", "-cp", Path(tlc).resolve(),
              "tlc2.TLC", "-noGenerateSpecTE", model.stem)
    states = re.search(r"([0-9,]+) distinct states found, 0 states left", log)
    require(states and "No error has been found" in log, log)
    return states[1] + " states"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["list", "show", "search", "validate", "check"])
    parser.add_argument("query", nargs="?", help="crate name, or text for search")
    args = parser.parse_args()
    crates = tomllib.loads((ROOT / "contracts.toml").read_text())
    order = validate(crates)
    if args.command in ("search", "show") and not args.query:
        parser.error("supply a query")
    if args.command == "search":
        for name, c in crates.items():
            for key in c["provides"]:
                line = describe(crates, f"{name}.{key}")
                if args.query.casefold() in line.casefold():
                    print(line)
        return
    if args.query:
        require(args.query in crates, f"unknown crate {args.query}")
        selected = {args.query}
        for name in reversed(order):
            if name in selected:
                selected.update(ref.split(".")[0] for ref in crates[name]["assumes"])
        order = [n for n in order if n in selected]
    pending = []
    for name in order:
        c = crates[name]
        if args.command == "list":
            print(name, f'({c["kind"]})', c.get("model", ""))
        elif args.command == "show":
            if name == args.query:
                print(name, f'({c["kind"]})')
                for ref in c["assumes"]:
                    print("  assumes ", describe(crates, ref))
                for key in c["provides"]:
                    print("  provides", describe(crates, f"{name}.{key}"))
        else:
            for key, p in c["provides"].items():
                if p.get("open"):
                    pending.append(f"{name}.{key}")
                    print("OPEN", describe(crates, pending[-1]), flush=True)
            if "model" in c:
                with TemporaryDirectory() as tmp:
                    work = Path(tmp)
                    checks = properties(work, name, c)
                    result = "typed"
                    if args.command == "check":
                        result = verify(work, ROOT / c["model"], checks)
                    print(name, result, *checks["val"], *checks["temporal"], flush=True)
    if pending:
        raise ValueError("unresolved guarantees: " + ", ".join(pending))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, AttributeError) as error:
        sys.exit(f"contracts: {error}")
