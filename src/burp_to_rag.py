import os
import sys
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("report", help="Path to Burp HTML report")
parser.add_argument("--offline", action="store_true", help="Run fully offline, no HF hub checks")
parser.add_argument("--top-k", type=int, default=5, help="Number of matches to retrieve")
parser.add_argument("--all-matches", action="store_true", help="Show all matches regardless of score")
args = parser.parse_args()

if args.offline:
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_DATASETS_OFFLINE"] = "1"
    print("Running in offline mode")

from parse_burp import parse_burp_html
from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer
import textwrap

COLLECTION_NAME = "vulnerability_kb"
EMBED_MODEL = "nomic-ai/nomic-embed-text-v1"
SCORE_THRESHOLD = 0.65

SEVERITY_COLORS = {
    "High":        "\033[91m",
    "Medium":      "\033[93m",
    "Low":         "\033[94m",
    "Information": "\033[96m",
}
RESET = "\033[0m"
BOLD  = "\033[1m"

TYPE_LABELS = {
    "CWE":       "\033[95m[CWE]      \033[0m",
    "CVE":       "\033[91m[CVE]      \033[0m",
    "ExploitDB": "\033[93m[ExploitDB]\033[0m",
}

def wrap(text, width=80, indent="    "):
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=indent)

print("Loading model...")
model = SentenceTransformer(EMBED_MODEL, trust_remote_code=True)
client = QdrantClient(path="./qdrant_storage")

def enrich_finding(finding, top_k=5):
    query = f"{finding['name']} {finding['detail']} {finding['remediation']}"
    vector = model.encode(query, normalize_embeddings=True).tolist()
    results = client.query_points(
        collection_name=COLLECTION_NAME,
        query=vector,
        limit=top_k
    ).points
    if not args.all_matches:
        results = [r for r in results if r.score >= SCORE_THRESHOLD]
    return results

findings = parse_burp_html(args.report)

print()
print(f"{BOLD}{"="*70}{RESET}")
print(f"{BOLD}  BURP SUITE REPORT ANALYSIS{RESET}")
print(f"{BOLD}  Report: {args.report}{RESET}")
print(f"{BOLD}  Findings: {len(findings)}{RESET}")
if not args.all_matches:
    print(f"{BOLD}  Score threshold: {SCORE_THRESHOLD}{RESET}")
else:
    print(f"{BOLD}  Showing all matches (no threshold){RESET}")
print(f"{BOLD}{"="*70}{RESET}")

for i, f in enumerate(findings, 1):
    sev = f["severity"]
    col = SEVERITY_COLORS.get(sev, "")

    print()
    print(f"{BOLD}  FINDING {i}/{len(findings)}{RESET}")
    print(f"  {"-"*66}")
    print(f"  {BOLD}Name:{RESET}       {f['name']}")
    print(f"  {BOLD}Severity:{RESET}   {col}{sev}{RESET} / {f['confidence']}")
    print(f"  {BOLD}Host:{RESET}       {f['host']}{f['path']}")

    if f["detail"]:
        print(f"  {BOLD}Detail:{RESET}")
        print(wrap(f["detail"]))

    if f["remediation"]:
        print(f"  {BOLD}Remediation:{RESET}")
        print(wrap(f["remediation"]))

    print()
    print(f"  {BOLD}KNOWLEDGE BASE MATCHES:{RESET}")
    print(f"  {"-"*66}")

    matches = enrich_finding(f, top_k=args.top_k)
    if not matches:
        print(f"  No matches above threshold {SCORE_THRESHOLD}. Use --all-matches to see all.")
    else:
        for m in matches:
            p = m.payload
            label = TYPE_LABELS.get(p["type"], f"[{p['type']}]")
            desc = p.get("name", p.get("description", ""))
            score_col = "\033[92m" if m.score >= 0.70 else "\033[93m" if m.score >= 0.65 else "\033[91m"
            print(f"  {label} {BOLD}{p['id']}{RESET}  (score: {score_col}{m.score:.3f}{RESET})")
            print(wrap(desc))
            print()

    print(f"{BOLD}{"="*70}{RESET}")
