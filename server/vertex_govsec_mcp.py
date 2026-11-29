from pathlib import Path
import duckdb
from fastmcp import FastMCP

mcp = FastMCP("vertex-govsec")
DB_PATH = Path(__file__).resolve().parent.parent / "data" / "vertex_govsec.duckdb"


def _run_query(sql: str, params: list) -> list[dict]:
    con = duckdb.connect(str(DB_PATH), read_only=True)
    try:
        cur = con.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


@mcp.tool()
def search_cisa_kev(query: str, limit: int = 10) -> list[dict]:
    """Busca vulnerabilidades activas en CISA KEV por CVE, fabricante, producto o descripción."""
    like_q = f"%{query.strip().lower()}%"
    safe_limit = max(1, min(limit, 50))
    return _run_query(
        """
        SELECT record_hash, cve_id, vendor_project, product, vulnerability_name,
               date_added, due_date, known_ransomware, cwes
        FROM cisa_kev
        WHERE LOWER(cve_id) LIKE ?
           OR LOWER(vendor_project) LIKE ?
           OR LOWER(product) LIKE ?
           OR LOWER(short_description) LIKE ?
        ORDER BY date_added DESC
        LIMIT ?
        """,
        [like_q, like_q, like_q, like_q, safe_limit],
    )


@mcp.tool()
def get_ransomware_alerts(limit: int = 10) -> list[dict]:
    """Devuelve las vulnerabilidades más recientes de CISA KEV confirmadas en campañas de Ransomware."""
    safe_limit = max(1, min(limit, 50))
    return _run_query(
        """
        SELECT record_hash, cve_id, vendor_project, product, vulnerability_name,
               date_added, due_date, required_action
        FROM cisa_kev
        WHERE known_ransomware = 'Known'
        ORDER BY date_added DESC
        LIMIT ?
        """,
        [safe_limit],
    )


@mcp.tool()
def audit_vendor_stack(vendor_name: str) -> dict:
    """Audita cuántos CVEs activos y de ransomware tiene un fabricante específico (ej. Microsoft, Fortinet, Cisco)."""
    like_v = f"%{vendor_name.strip().lower()}%"
    rows = _run_query(
        """
        SELECT cve_id, product, date_added, due_date, known_ransomware
        FROM cisa_kev
        WHERE LOWER(vendor_project) LIKE ?
        ORDER BY date_added DESC
        LIMIT 25
        """,
        [like_v],
    )
    ransom_count = sum(1 for r in rows if r["known_ransomware"] == "Known")
    return {
        "vendor_query": vendor_name,
        "matches_shown": len(rows),
        "ransomware_linked": ransom_count,
        "cves": rows,
    }


if __name__ == "__main__":
    mcp.run()