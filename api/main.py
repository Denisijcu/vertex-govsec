import json
import re
from pathlib import Path
import duckdb
import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, ValidationError

app = FastAPI(title="Vertex-GovSec API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:4200"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "vertex_govsec.duckdb"


LM_STUDIO_URL = "http://127.0.0.1:1234/v1/chat/completions"
MODEL_ID = "vertex-govsec-2b"

SYSTEM_INSTRUCTION = (
    "Eres Vertex-GovSec, un agente de inteligencia de amenazas y respuesta a incidentes (SOC/Red Team). "
    "Analiza la vulnerabilidad del catálogo CISA KEV y devuelve ÚNICAMENTE un objeto JSON válido "
    "con el puntaje de riesgo, alerta de ransomware, vector probable y protocolo de mitigación inmediata. "
    "No agregues texto fuera del JSON."
)


class TriageRequest(BaseModel):
    cve_id: str = Field(..., min_length=4, max_length=64)


class GovSecTriageSchema(BaseModel):
    cve_id: str
    vendor: str
    product: str
    risk_score: int = Field(..., ge=0, le=100)
    ransomware_campaign: bool
    attack_vector: str
    cisa_due_date: str
    cwes: str
    tactical_summary: str
    mitigation_protocol: list[str]


def _query_db(sql: str, params: list) -> list[dict]:
    con = duckdb.connect(str(DB_PATH), read_only=True)
    try:
        cur = con.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _strip_code_fences(text: str) -> str:
    """Elimina envoltorios ```json ... ``` si el modelo los llegara a emitir."""
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


@app.get("/api/v1/cves")
def list_cves(
    q: str = Query(default="", max_length=120),
    ransomware: str = Query(default="ALL"),
    limit: int = Query(default=25, ge=1, le=100),
):
    sql = """
        SELECT record_hash, cve_id, vendor_project, product, vulnerability_name,
               date_added, short_description, required_action, due_date,
               known_ransomware, cwes
        FROM cisa_kev
        WHERE 1=1
    """
    params: list = []

    if q.strip():
        like_q = f"%{q.strip().lower()}%"
        sql += (
            " AND (LOWER(cve_id) LIKE ? OR LOWER(vendor_project) LIKE ? "
            "OR LOWER(product) LIKE ? OR LOWER(short_description) LIKE ?)"
        )
        params.extend([like_q, like_q, like_q, like_q])

    if ransomware in ("Known", "Unknown"):
        sql += " AND known_ransomware = ?"
        params.append(ransomware)

    sql += " ORDER BY date_added DESC LIMIT ?"
    params.append(limit)
    return {"items": _query_db(sql, params)}


@app.post("/api/v1/triage")
async def run_triage(req: TriageRequest):
    rows = _query_db(
        "SELECT * FROM cisa_kev WHERE cve_id = ? LIMIT 1",
        [req.cve_id.strip()],
    )
    if not rows:
        raise HTTPException(status_code=404, detail="CVE no encontrado en DuckDB")

    r = rows[0]
    prompt = (
        f"{SYSTEM_INSTRUCTION}\n\n"
        f"### REPORTE CISA KEV\n"
        f"- CVE ID: {r['cve_id']}\n"
        f"- Fabricante: {r['vendor_project']}\n"
        f"- Producto: {r['product']}\n"
        f"- Vulnerabilidad: {r['vulnerability_name']}\n"
        f"- Fecha Agregada: {r['date_added']} | Fecha Límite CISA: {r['due_date']}\n"
        f"- Uso en Ransomware: {r['known_ransomware']}\n"
        f"- CWEs: {r['cwes']}\n"
        f"- Descripción: {r['short_description']}\n"
        f"- Acción Requerida: {r['required_action']}\n"
    )

    payload = {
        "model": MODEL_ID,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.1,
        "repeat_penalty": 1.15,
        "max_tokens": 512,
    }

    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(LM_STUDIO_URL, json=payload)
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Error en LM Studio: {resp.text}")

    raw_content = _strip_code_fences(resp.json()["choices"][0]["message"]["content"])

    try:
        parsed = GovSecTriageSchema.model_validate_json(raw_content).model_dump()
    except (json.JSONDecodeError, ValidationError):
        return {
            "record_hash": r["record_hash"],
            "valid_json": False,
            "raw_output": raw_content,
        }

    return {"record_hash": r["record_hash"], "valid_json": True, "triage": parsed}