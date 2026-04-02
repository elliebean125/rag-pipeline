from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer

COLLECTION_NAME = "vulnerability_kb"
EMBED_MODEL = "nomic-ai/nomic-embed-text-v1"

print("Loading model and connecting to Qdrant...")
model = SentenceTransformer(EMBED_MODEL, trust_remote_code=True)
client = QdrantClient(path="./qdrant_storage")

def query_vulnerability(finding_text, top_k=5):
    vector = model.encode(finding_text, normalize_embeddings=True).tolist()
    results = client.query_points(
        collection_name=COLLECTION_NAME,
        query=vector,
        limit=top_k
    ).points
    print(f"\nQuery: {finding_text}")
    print("-" * 60)
    for r in results:
        p = r.payload
        print(f"Score: {r.score:.3f} | Type: {p['type']} | ID: {p['id']}")
        print(f"  {p.get('name', p.get('description', ''))[:120]}")
        print()

# Test with sample Burp findings
query_vulnerability("SQL injection in login form username parameter")
query_vulnerability("Cross-site scripting reflected XSS in search field")
query_vulnerability("Missing X-Frame-Options header clickjacking")
