### 2. README del Proyecto para GitHub (`E:\vertex-govsec\README.md`)

```markdown
# Vertex-GovSec

Plataforma local de **inteligencia de amenazas (CTI)**, auditoría de stack y **triage SOC 100% offline**, desarrollada por **Vertex Coders LLC**.

Ingesta el catálogo oficial **CISA KEV (Known Exploited Vulnerabilities)** en una bóveda analítica **DuckDB** con trazabilidad criptográfica **SHA-256**, ejecuta triage determinista mediante el modelo local **`vertex-govsec-2b`** (fine-tuned sobre `google/gemma-2-2b-it` con QLoRA en Unsloth), expone herramientas de auditoría vía **FastMCP** y ofrece una consola SOC bilingüe (`ES`/`EN`) en **Angular 22 (Zoneless + Signals + Material 3)**.

---

## Arquitectura

| Capa | Tecnología | Responsabilidad |
| :--- | :--- | :--- |
| **Ingesta y Ledger** | Python + CISA KEV Feed + DuckDB | Descarga de vulnerabilidades explotadas activamente (1,808 CVEs / 362 ligados a Ransomware), sanitización OWASP LLM01 y hash **SHA-256**. |
| **Motor IA Local** | `vertex-govsec-2b` (GGUF `Q4_K_M`) | Triage táctico en JSON estricto vía **LM Studio** (`127.0.0.1:1234`). |
| **Agente MCP** | FastMCP (`stdio`) | Herramientas de búsqueda de CVEs, alertas de ransomware y auditoría de fabricantes para clientes MCP. |
| **Backend API** | FastAPI + Uvicorn + HTTPX + Pydantic | Consultas SQL parametrizadas a DuckDB y validación estricta de esquema JSON sobre la salida del LLM. |
| **Consola SOC** | Angular 22 + Signals + Material 3 | KPIs en tiempo real, filtros rápidos (Ransomware, RCE, Fabricantes), exportación JSON, ledger SHA-256 y Guía SOC integrada. |

---

## Seguridad y Hardening (OWASP LLM Top 10)

- **OWASP LLM01 (Prompt Injection):** Sanitización de caracteres de control y neutralización de delimitadores de inyección en todos los campos ingeridos desde CISA KEV antes de persistir o entrenar.
- **OWASP LLM05 (Improper Output Handling):** Validación estricta del esquema de respuesta del modelo mediante `GovSecTriageSchema` (**Pydantic**) en FastAPI y renderizado seguro en Angular sin `innerHTML`.
- **SQL Injection Prevention:** Consultas 100% parametrizadas (`?`) en DuckDB tanto en FastAPI como en FastMCP.
- **Trazabilidad Forense:** Cada CVE recibe una huella determinista **SHA-256** (`record_hash`) incluida en la consola y en los reportes JSON exportados.
- **Superficie Local Restringida:** FastAPI escucha exclusivamente en `127.0.0.1:8000` con CORS limitado a `http://localhost:4200`.

---

## Estructura del Repositorio

```text
vertex-govsec/
├── api/
│   └── main.py                    # Backend FastAPI (CVEs + triage validado con Pydantic)
├── data/                          # Generado localmente (ignorado en git)
│   ├── vertex_govsec.duckdb       # Bóveda analítica CISA KEV con ledger SHA-256
│   └── vertex_govsec_sft.jsonl    # Dataset SFT sanitizado (1,000 ejemplos)
├── frontend/                      # Consola SOC Angular 22 Zoneless + Material 3 (ES/EN)
├── scripts/
│   └── build_govsec_dataset.py    # Ingesta CISA KEV -> DuckDB -> JSONL
├── server/
│   └── vertex_govsec_mcp.py       # Servidor FastMCP (stdio)
├── .gitignore
└── README.md
Instalación y Arranque Rápido
1. Preparar entorno Python e ingestar CISA KEV
PowerShell
python -m venv .env
.\.env\Scripts\Activate.ps1
pip install duckdb requests fastmcp fastapi uvicorn httpx pydantic

# Descargar catálogo oficial CISA KEV y construir bóveda DuckDB
python .\scripts\build_govsec_dataset.py
2. Cargar el modelo local en LM Studio
Descarga vertex-govsec-2b (Q4_K_M GGUF) desde Hugging Face: Denisijcu/vertex-govsec-2b-gguf.

Cárgalo en LM Studio y levanta el servidor local en http://127.0.0.1:1234.

Verifica que MODEL_ID en api/main.py coincida con el identificador cargado en LM Studio.

3. Levantar Backend y Consola SOC
PowerShell
# Terminal 1 — Backend FastAPI
.\.env\Scripts\Activate.ps1
uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Frontend Angular 22
cd frontend
npm install
npx ng serve --open
Consola SOC: http://localhost:4200

Swagger / OpenAPI: http://127.0.0.1:8000/docs

Integración MCP (mcp.json)
Expone las herramientas search_cisa_kev, get_ransomware_alerts y audit_vendor_stack a cualquier cliente compatible con MCP:

JSON
{
  "mcpServers": {
    "vertex-govsec": {
      "command": "E:\\vertex-govsec\\.env\\Scripts\\python.exe",
      "args": [
        "E:\\vertex-govsec\\server\\vertex_govsec_mcp.py"
      ]
    }
  }
}
Desarrollado por Denis Sánchez Leyva — Vertex Coders LLC

vertexcoders.com | contact@vertexcoders.com