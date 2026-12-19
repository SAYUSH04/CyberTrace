"""Day 21: refresh the MITRE ATT&CK data from MITRE's official STIX feed.

From the backend folder (venv active):

    python scripts/update_attack.py                 # download the latest Enterprise ATT&CK (about 55 MB)
    python scripts/update_attack.py --file ea.json  # or use a file you already downloaded

Writes data/attack/enterprise-attack.compact.json: every current technique with its official
name, tactics, platforms, a short description and MITRE's mitigations. Revoked and deprecated
techniques are listed separately so a rule that uses one is caught by the tests.
The full feed is not kept (too big for git); the compact file is.
"""

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.attack.catalog import CATALOG_PATH  # noqa: E402

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
CODE = re.compile(r"<code>(.*?)</code>")


def clean(text: str, limit: int) -> str:
    text = CODE.sub(r"\1", LINK.sub(r"\1", CITATION.sub("", text or ""))).strip()
    first = text.split("\n\n")[0].strip()
    if len(first) > limit:
        cut = first[:limit].rsplit(". ", 1)[0]
        first = (cut if len(cut) > limit // 2 else first[:limit].rsplit(" ", 1)[0]) + "..."
    return first


def attack_id(obj: dict) -> str | None:
    return next((r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)


def compact(bundle: dict) -> dict:
    objs = bundle["objects"]
    by_ref = {o["id"]: o for o in objs}
    collection = next((o for o in objs if o["type"] == "x-mitre-collection"), {})
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objs if o["type"] == "x-mitre-tactic"}
    mitigations: dict[str, list[dict]] = {}
    for r in objs:
        if r["type"] != "relationship" or r.get("relationship_type") != "mitigates" or r.get("revoked"):
            continue
        m = by_ref.get(r["source_ref"])
        if not m or m.get("revoked") or m.get("x_mitre_deprecated"):
            continue
        mitigations.setdefault(r["target_ref"], []).append(
            {"id": attack_id(m), "name": m["name"], "how": clean(r.get("description", ""), 240)})
    techniques, retired = {}, {}
    for o in objs:
        if o["type"] != "attack-pattern" or not (tid := attack_id(o)):
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            retired[tid] = "revoked" if o.get("revoked") else "deprecated"
            continue
        techniques[tid] = {
            "name": o["name"],
            "tactics": [tactics.get(p["phase_name"], p["phase_name"]) for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
            "description": clean(o.get("description", ""), 450),
            "mitigations": sorted(mitigations.get(o["id"], []), key=lambda m: m["id"] or ""),
        }
    for tid, t in techniques.items():  # sub-techniques: "Brute Force: Password Guessing", as on attack.mitre.org
        parent = techniques.get(tid.split(".")[0])
        t["full_name"] = f"{parent['name']}: {t['name']}" if "." in tid and parent else t["name"]
    return {"source": URL, "attack_version": collection.get("x_mitre_version"), "modified": collection.get("modified"),
            "tactics": tactics, "techniques": dict(sorted(techniques.items())), "retired": dict(sorted(retired.items()))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--file", help="a downloaded enterprise-attack.json instead of the URL")
    args = parser.parse_args()
    if args.file:
        bundle = json.loads(Path(args.file).read_text(encoding="utf-8"))
    else:
        print(f"Downloading {URL} ...")
        with urllib.request.urlopen(URL, timeout=120) as r:  # noqa: S310 (fixed https URL)
            bundle = json.load(r)
    data = compact(bundle)
    CATALOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CATALOG_PATH.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    size = CATALOG_PATH.stat().st_size // 1024
    print(f"ATT&CK v{data['attack_version']} ({data['modified'][:10]}): {len(data['techniques'])} techniques, "
          f"{sum(len(t['mitigations']) for t in data['techniques'].values())} technique-mitigation links, "
          f"{len(data['retired'])} retired -> {CATALOG_PATH} ({size} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
