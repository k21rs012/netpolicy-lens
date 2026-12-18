from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api import devices, diagnostics, diff, imports, matrix, policies, snapshots, topology

app = FastAPI(title="NetPolicy Lens API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:8080"], allow_methods=["*"], allow_headers=["*"])


@app.get("/api/health")
def health(): return {"status": "ok", "version": app.version}


for module in (imports, snapshots, diff, devices, policies, matrix, diagnostics, topology):
    app.include_router(module.router)
