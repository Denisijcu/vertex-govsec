import hashlib
import json
import re
from pathlib import Path
import duckdb
import requests

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DB_PATH = DATA_DIR / "vertex_govsec.duckdb"
SFT_PATH = DATA_DIR / "vertex_govsec_sft.jsonl"

SYSTEM_INSTRUCTION = (
    "Eres Vertex-GovSec, un agente de inteligencia de amenazas y respuesta a incidentes (SOC/Red Team). "
    "Analiza la vulnerabilidad del catálogo CISA KEV y devuelve ÚNICAMENTE un objeto JSON válido "
    "con el puntaje de riesgo, alerta de ransomware, vector probable y protocolo de mitigación inmediata. "
    "No agregues texto fuera del JSON."
)


def sanitize_text(text: str | None, max_len: int = 1200) -> str:
    """Hardening OWASP LLM01: limpia caracteres de control y neutraliza delimitadores de inyección."""
    if not text:
        return "N/A"
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(text))
    cleaned = re.sub(r"(?i)(ignore previous instructions|system:|assistant:|<\|.*?\|>)", "[REDACTED]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def compute_hash(rec: dict) -> str:
    payload = f"{rec['cve_id']}|{rec['vendor_project']}|{rec['product']}|{rec['date_added']}|{rec['due_date']}|{rec['known_ransomware']}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_deterministic_triage(rec: dict) -> dict:
    is_ransomware = rec["known_ransomware"].lower() == "known"
    desc_lower = rec["short_description"].lower()

    # Puntaje determinista basado en explotación activa + ransomware + impacto crítico
    score = 80
    if is_ransomware:
        score = 98
    elif any(k in desc_lower for k in ("remote code execution", "rce", "command injection", "deserialization", "authentication bypass")):
        score = 92
    elif any(k in desc_lower for k in ("privilege escalation", "memory corruption", "use-after-free", "out-of-bounds")):
        score = 86

    # Clasificación de vector
    if "remote code execution" in desc_lower or "command injection" in desc_lower:
        vector = "Remote Code Execution (RCE)"
    elif "authentication bypass" in desc_lower or "improper authentication" in desc_lower:
        vector = "Authentication Bypass"
    elif "privilege escalation" in desc_lower:
        vector = "Privilege Escalation"
    elif "sql injection" in desc_lower:
        vector = "SQL Injection"
    elif "cross-site scripting" in desc_lower or "xss" in desc_lower:
        vector = "Cross-Site Scripting (XSS)"
    else:
        vector = "Active Exploitation / Memory or Logic Flaw"

    protocol = [
        f"Aplicar el parche o mitigación oficial del fabricante antes del {rec['due_date']} ({rec['required_action']}).",
        f"Auditar activos expuestos ejecutando {rec['vendor_project']} {rec['product']} y verificar indicadores de compromiso (IoCs) en logs.",
    ]
    if is_ransomware:
        protocol.append("PRIORIDAD RANSOMWARE: Aislar instancias expuestas a Internet, validar backups inmutables y activar monitoreo EDR/SOAR.")
    else:
        protocol.append("Aplicar segmentación de red o reglas WAF/IPS temporales si el parche no puede desplegarse en menos de 24 horas.")

    return {
        "cve_id": rec["cve_id"],
        "vendor": rec["vendor_project"],
        "product": rec["product"],
        "risk_score": score,
        "ransomware_campaign": is_ransomware,
        "attack_vector": vector,
        "cisa_due_date": rec["due_date"],
        "cwes": rec["cwes"],
        "tactical_summary": rec["short_description"],
        "mitigation_protocol": protocol,
    }


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[+] Descargando catálogo oficial CISA KEV desde {CISA_KEV_URL} ...")
    resp = requests.get(CISA_KEV_URL, timeout=30)
    resp.raise_for_status()
    raw_data = resp.json()

    vulns = raw_data.get("vulnerabilities", [])
    print(f"[+] Registros recibidos: {len(vulns)} (Versión catálogo: {raw_data.get('catalogVersion', 'N/A')})")

    records = []
    for v in vulns:
        cwes_list = v.get("cwes", [])
        cwes_str = ", ".join(cwes_list) if isinstance(cwes_list, list) and cwes_list else "N/A"

        rec = {
            "cve_id": sanitize_text(v.get("cveID"), 64),
            "vendor_project": sanitize_text(v.get("vendorProject"), 200),
            "product": sanitize_text(v.get("product"), 250),
            "vulnerability_name": sanitize_text(v.get("vulnerabilityName"), 350),
            "date_added": sanitize_text(v.get("dateAdded"), 32),
            "short_description": sanitize_text(v.get("shortDescription"), 1000),
            "required_action": sanitize_text(v.get("requiredAction"), 600),
            "due_date": sanitize_text(v.get("dueDate"), 32),
            "known_ransomware": sanitize_text(v.get("knownRansomwareCampaignUse"), 32),
            "cwes": sanitize_text(cwes_str, 150),
            "notes": sanitize_text(v.get("notes"), 600),
        }
        rec["record_hash"] = compute_hash(rec)
        records.append(rec)

    # 1. Persistir en DuckDB
    if DB_PATH.exists():
        DB_PATH.unlink()

    con = duckdb.connect(str(DB_PATH))
    con.execute("""
        CREATE TABLE cisa_kev (
            record_hash VARCHAR PRIMARY KEY,
            cve_id VARCHAR,
            vendor_project VARCHAR,
            product VARCHAR,
            vulnerability_name VARCHAR,
            date_added VARCHAR,
            short_description VARCHAR,
            required_action VARCHAR,
            due_date VARCHAR,
            known_ransomware VARCHAR,
            cwes VARCHAR,
            notes VARCHAR
        )
    """)

    con.executemany(
        """
        INSERT OR IGNORE INTO cisa_kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                r["record_hash"], r["cve_id"], r["vendor_project"], r["product"],
                r["vulnerability_name"], r["date_added"], r["short_description"],
                r["required_action"], r["due_date"], r["known_ransomware"],
                r["cwes"], r["notes"]
            )
            for r in records
        ],
    )

    total_db = con.execute("SELECT COUNT(*) FROM cisa_kev").fetchone()[0]
    ransom_db = con.execute("SELECT COUNT(*) FROM cisa_kev WHERE known_ransomware = 'Known'").fetchone()[0]
    con.close()

    # 2. Generar Dataset SFT (1,000 ejemplos más recientes para fine-tuning rápido en Kaggle)
    sorted_records = sorted(records, key=lambda x: x["date_added"], reverse=True)[:1000]
    with SFT_PATH.open("w", encoding="utf-8") as f:
        for r in sorted_records:
            user_prompt = (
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
            assistant_json = json.dumps(build_deterministic_triage(r), ensure_ascii=False)
            sample = {
                "conversations": [
                    {"role": "user", "content": user_prompt},
                    {"role": "assistant", "content": assistant_json},
                ]
            }
            f.write(json.dumps(sample, ensure_ascii=False) + "\n")

    print(f"[OK] DuckDB creada en: {DB_PATH}")
    print(f"     - Total CVEs en bóveda : {total_db}")
    print(f"     - Con Ransomware activo: {ransom_db}")
    print(f"[OK] Dataset SFT listo en  : {SFT_PATH} ({len(sorted_records)} ejemplos)")


if __name__ == "__main__":
    main()