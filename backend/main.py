
from fastapi import FastAPI

app = FastAPI(title="SentinelIQ API")

@app.get("/health")
def health():
    return {"status": "ok"}

