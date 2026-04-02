import json
import zipfile
import csv
import xml.etree.ElementTree as ET
from pathlib import Path
from qdrant_client import QdrantClient
from qdrant_client.models import VectorParams, Distance, PointStruct
from sentence_transformers import SentenceTransformer
from tqdm import tqdm

# Config
DATA_DIR = Path("data")
COLLECTION_NAME = "vulnerability_kb"
EMBED_MODEL = "nomic-ai/nomic-embed-text-v1"
VECTOR_SIZE = 768
BATCH_SIZE = 512

# Init
print("Loading embedding model...")
model = SentenceTransformer(EMBED_MODEL, trust_remote_code=True)
client = QdrantClient(path="./qdrant_storage")

# Create collection
if not client.collection_exists(COLLECTION_NAME):
  client.create_collection(
    collection_name=COLLECTION_NAME,
    vectors_config=VectorParams(size=VECTOR_SIZE, distance=Distance.COSINE)
)

point_id = 0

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

# Ingest CWE
print("Ingesting CWE...")
texts, payloads = [], []
with zipfile.ZipFile(DATA_DIR / "cwec_latest.xml.zip") as z:
    with z.open(z.namelist()[0]) as f:
        tree = ET.parse(f)
        root = tree.getroot()
        ns = {'cwe': 'http://cwe.mitre.org/cwe-7'}
        for weakness in root.findall('.//cwe:Weakness', ns):
            cwe_id = weakness.get('ID')
            name = weakness.get('Name', '')
            desc = weakness.findtext('cwe:Description', '', ns)
            texts.append(f"CWE-{cwe_id}: {name}. {desc}")
            payloads.append({"type": "CWE", "id": f"CWE-{cwe_id}", 
                           "name": name, "description": desc})

upload_batch(texts, payloads)
print(f"CWE done: {len(texts)} entries")

# Ingest ExploitDB in streaming batches
print("Ingesting ExploitDB...")
texts, payloads = [], []
total = 0
with open(DATA_DIR / "exploitdb.csv", encoding="utf-8", errors="ignore") as f:
    reader = csv.DictReader(f)
    for row in reader:
        texts.append(f"Exploit: {row.get('description', '')} Platform: {row.get('platform', '')} Type: {row.get('type', '')}")
        payloads.append({"type": "ExploitDB", "id": row.get('id', ''),
                        "description": row.get('description', ''),
                        "platform": row.get('platform', '')})
        if len(texts) >= BATCH_SIZE:
            upload_batch(texts, payloads)
            total += len(texts)
            print(f"  ExploitDB: {total} entries uploaded...")
            texts, payloads = [], []

# Upload remaining
if texts:
    upload_batch(texts, payloads)
    total += len(texts)

print(f"ExploitDB done: {total} entries")
print(f"Total vectors in Qdrant: {point_id}")
print("Ingestion complete!")
