from bs4 import BeautifulSoup
import sys

def parse_burp_html(filepath):
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        soup = BeautifulSoup(f.read(), "html.parser")

    findings = []

    for heading in soup.find_all(class_="BODH0"):
        finding = {
            "name": heading.get_text(strip=True),
            "severity": "",
            "confidence": "",
            "host": "",
            "path": "",
            "detail": "",
            "background": "",
            "remediation": ""
        }

        for sib in heading.find_next_siblings():
            cls = sib.get("class", [])
            if "BODH0" in cls:
                break
            if "summary_table" in cls:
                parts = sib.get_text(separator="|", strip=True).split("|")
                for i, part in enumerate(parts):
                    if part == "Severity:" and i+1 < len(parts):
                        finding["severity"] = parts[i+1].strip()
                    elif part == "Confidence:" and i+1 < len(parts):
                        finding["confidence"] = parts[i+1].strip()
                    elif part == "Host:" and i+1 < len(parts):
                        finding["host"] = parts[i+1].strip()
                    elif part == "Path:" and i+1 < len(parts):
                        finding["path"] = parts[i+1].strip()
            if "TEXT" in cls:
                prev = sib.find_previous_sibling()
                if prev:
                    label = prev.get_text(strip=True).lower()
                    val = sib.get_text(strip=True)
                    if "issue detail" in label:
                        finding["detail"] = val
                    elif "issue background" in label:
                        finding["background"] = val
                    elif "issue remediation" in label:
                        finding["remediation"] = val

        if finding["name"]:
            findings.append(finding)

    return findings

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 parse_burp.py <report.html>")
        sys.exit(1)
    findings = parse_burp_html(sys.argv[1])
    print(f"Found {len(findings)} issues\n")
    for f in findings:
        print(f"--- {f['name']} ---")
        print(f"  Severity:    {f['severity']} / {f['confidence']}")
        print(f"  Host:        {f['host']}{f['path']}")
        print(f"  Detail:      {f['detail'][:150]}")
        print(f"  Remediation: {f['remediation'][:150]}")
        print()
