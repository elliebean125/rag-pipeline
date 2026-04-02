import zipfile
import json
from pathlib import Path
from qdrant_client import QdrantClient
from qdrant_client.models import PointStruct
from sentence_transformers import SentenceTransformer
from tqdm import tqdm

DATA_DIR = Path("data")
COLLECTION_NAME = "vulnerability_kb"
EMBED_MODEL = "nomic-ai/nomic-embed-text-v1"
BATCH_SIZE = 64
MAX_CVES = 3000
RECENT_YEARS = {"2024", "2025"}
WEB_KEYWORDS = {"http", "web", "sql", "xss", "csrf", "injection",
                "authentication", "authorization", "session", "cookie",
                "php", "apache", "nginx", "iis", "ssl", "tls"}

print("Loading model...")
model = SentenceTransformer(EMBED_MODEL, trust_remote_code=True)
client = QdrantClient(path="./qdrant_storage")

collection = client.get_collection(COLLECTION_NAME)
point_id = collection.points_count

def is_web_relevant(description):
    desc_lower = description.lower()
    return any(kw in desc_lower for kw in WEB_KEYWORDS)

def extract_cvss(data):
    cvss = {"score": None, "severity": None, "vector": None}
    try:
        metrics = data["containers"]["cna"]["metrics"]
        for m in metrics:
            if "cvssV3_1" in m:
                c = m["cvssV3_1"]
                cvss["score"] = c.get("baseScore")
                cvss["severity"] = c.get("baseSeverity")
                cvss["vector"] = c.get("attackVector")
                break
            elif "cvssV3_0" in m:
                c = m["cvssV3_0"]
                cvss["score"] = c.get("baseScore")
                cvss["severity"] = c.get("baseSeverity")
                cvss["vector"] = c.get("attackVector")
                break
    except (KeyError, TypeError):
        pass
    return cvss

def upload_batch(texts, payloads):
    global point_id
    vectors = model.encode(texts, batch_size=BATCH_SIZE,
                          normalize_embeddings=True,
                          show_progress_bar=False).tolist()
    points = [
        PointStruct(id=point_id + i, vector=vectors[i], payload=payloads[i])
        for i in range(len(texts))
    ]
    client.upsert(collection_name=COLLECTION_NAME, points=points)
    point_id += len(texts)

print("Ingesting CVEs with CVSS scores...")
texts, payloads = [], []
total = 0
skipped = 0
has_cvss = 0

with zipfile.ZipFile(DATA_DIR / "cve-list.zip") as z:
    all_files = [n for n in z.namelist()
                 if n.endswith(".json")
                 and any(f"/cves/{yr}/" in n for yr in RECENT_YEARS)]

    print(f"Found {len(all_files)} CVE files from 2024-2025")

    for filename in tqdm(all_files):
        if total >= MAX_CVES:
            print(f"Reached cap of {MAX_CVES} CVEs")
            break
        try:
            with z.open(filename) as f:
                data = json.load(f)

            cve_id = filename.split("/")[-1].replace(".json", "")

            desc = ""
            try:
                descs = data["containers"]["cna"]["descriptions"]
                for d in descs:
                    if d.get("lang") == "en":
                        desc = d["value"]
                        break
            except (KeyError, IndexError):
                skipped += 1
                continue

            if not desc or not is_web_relevant(desc):
                skipped += 1
                continue

            cvss = extract_cvss(data)
            if cvss["score"]:
                has_cvss += 1

            text = f"{cve_id}: {desc}"
            texts.append(text)
            payloads.append({
                "type": "CVE",
                "id": cve_id,
                "description": desc,
                "cvss_score": cvss["score"],
                "cvss_severity": cvss["severity"],
                "cvss_vector": cvss["vector"]
            })

            if len(texts) >= BATCH_SIZE:
                upload_batch(texts, payloads)
                total += len(texts)
                print(f"  CVE: {total} uploaded ({has_cvss} with CVSS), {skipped} skipped...")
                texts, payloads = [], []

        except Exception:
            skipped += 1
            continue

if texts:
    upload_batch(texts, payloads)
    total += len(texts)

print(f"CVE ingestion complete: {total} uploaded ({has_cvss} with CVSS), {skipped} skipped")
print(f"Total vectors in Qdrant: {point_id}")
