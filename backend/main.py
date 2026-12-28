import os
import threading
import requests
import psycopg2
import psycopg2.extras
from contextlib import asynccontextmanager, closing
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timedelta, timezone
from typing import Optional
from dotenv import load_dotenv
load_dotenv()
import pandas as pd
from xgboost import XGBRegressor
import shap
import numpy as np
from xgboost import XGBClassifier

from core import (
    MITRE_RULES,
    heuristic_seed_score,
    match_mitre,
    severity_label,
    split_into_groups,
)

WAZUH_INDEXER_URL = os.getenv("WAZUH_INDEXER_URL")
WAZUH_USER = os.getenv("WAZUH_USER")
WAZUH_PASSWORD = os.getenv("WAZUH_PASSWORD")
DATABASE_URL = os.getenv("DATABASE_URL")
MAX_INGEST_ALERTS = int(os.getenv("MAX_INGEST_ALERTS", "50000"))
API_KEY = os.getenv("API_KEY")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "60"))
SYNC_INTERVAL_SECONDS = int(os.getenv("SYNC_INTERVAL_SECONDS", "60"))
_sync_lock = threading.Lock()
_stop_sync_event = threading.Event()


def _background_sync_loop():
    if _stop_sync_event.wait(5):
        return
    while not _stop_sync_event.is_set():
        if WAZUH_INDEXER_URL and WAZUH_USER and WAZUH_PASSWORD:
            if _sync_lock.acquire(blocking=False):
                try:
                    sync_wazuh_to_sentineliq(locked=True)
                except Exception as exc:
                    print(f"[background-sync] error: {exc}", flush=True)
                finally:
                    _sync_lock.release()
        if _stop_sync_event.wait(SYNC_INTERVAL_SECONDS):
            break


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _stop_sync_event.clear()
    sync_thread = None
    if WAZUH_INDEXER_URL and WAZUH_USER and WAZUH_PASSWORD and SYNC_INTERVAL_SECONDS > 0:
        sync_thread = threading.Thread(target=_background_sync_loop, name="sentineliq-sync", daemon=True)
        sync_thread.start()
    try:
        yield
    finally:
        _stop_sync_event.set()
        if sync_thread is not None:
            sync_thread.join(timeout=5)


def get_wazuh_verify():
    ca_bundle = os.getenv("WAZUH_CA_BUNDLE")
    if ca_bundle and os.path.exists(ca_bundle):
        return ca_bundle
    return os.getenv("WAZUH_VERIFY_TLS", "false").lower() in ("true", "1", "yes")


app = FastAPI(title="SentinelIQ API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def verify_api_key_middleware(request: Request, call_next):
    if API_KEY:
        path = request.url.path
        if path not in ("/health", "/api/health", "/wazuh/test", "/docs", "/openapi.json"):
            req_key = request.headers.get("X-API-Key") or request.headers.get("x-api-key")
            if req_key != API_KEY:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Unauthorized: Invalid or missing X-API-Key header"},
                )
    return await call_next(request)


@app.get("/health")
def health():
    return {"status": "ok"}


def get_db_connection():
    return psycopg2.connect(DATABASE_URL)


@app.get("/wazuh/test")
def test_wazuh_connection():
    try:
        response = requests.get(
            WAZUH_INDEXER_URL,
            auth=(WAZUH_USER, WAZUH_PASSWORD),
            verify=get_wazuh_verify(),
            timeout=10,
        )
        return {"connected": True, "wazuh_response": response.json()}
    except Exception as e:
        return {"connected": False, "error": str(e)}


def _ingest_wazuh_alerts():
    scroll_id = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        # Query only alerts newer than (latest stored alert timestamp minus 2 minutes)
        cur.execute("SELECT MAX(timestamp) FROM alerts")
        latest_ts = cur.fetchone()[0]

        query_url = f"{WAZUH_INDEXER_URL}/wazuh-alerts-*/_search?scroll=1m"
        query_body = {
            "size": 1000,
            "sort": [{"@timestamp": {"order": "asc"}}],
        }

        if latest_ts is not None:
            since_dt = latest_ts - timedelta(minutes=2)
            query_body["query"] = {
                "range": {
                    "@timestamp": {
                        "gte": since_dt.isoformat()
                    }
                }
            }

        response = requests.post(
            query_url,
            auth=(WAZUH_USER, WAZUH_PASSWORD),
            json=query_body,
            verify=get_wazuh_verify(),
            timeout=15,
        )

        if response.status_code == 404:
            cur.close()
            conn.close()
            return {
                "inserted": 0,
                "fetched": 0,
                "ingested": 0,
                "message": "No alert index exists yet — no alerts have been generated by Wazuh so far. This is expected until you run an attack simulation.",
            }

        response.raise_for_status()
        data = response.json()
        scroll_id = data.get("_scroll_id")
        hits = data.get("hits", {}).get("hits", [])

        inserted = 0
        fetched = 0

        while hits and fetched < MAX_INGEST_ALERTS:
            batch_count = len(hits)
            fetched += batch_count

            for hit in hits:
                source = hit.get("_source", {})
                wazuh_id = hit.get("_id")
                timestamp = source.get("@timestamp")
                rule = source.get("rule", {})
                agent = source.get("agent", {})

                cur.execute(
                    """
                    INSERT INTO alerts (wazuh_alert_id, timestamp, rule_id, severity, source_ip, destination_ip, host, description, raw_json)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (wazuh_alert_id) DO NOTHING
                    """,
                    (
                        wazuh_id,
                        timestamp,
                        str(rule.get("id")),
                        rule.get("level"),
                        source.get("srcip"),
                        source.get("dstip"),
                        agent.get("name"),
                        rule.get("description"),
                        psycopg2.extras.Json(source) if source else None,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1

            conn.commit()

            if fetched >= MAX_INGEST_ALERTS or batch_count < 1000 or not scroll_id:
                break

            # Fetch next page using the scroll API
            scroll_url = f"{WAZUH_INDEXER_URL}/_search/scroll"
            scroll_response = requests.post(
                scroll_url,
                auth=(WAZUH_USER, WAZUH_PASSWORD),
                json={"scroll": "1m", "scroll_id": scroll_id},
                verify=get_wazuh_verify(),
                timeout=15,
            )
            scroll_response.raise_for_status()
            scroll_data = scroll_response.json()
            scroll_id = scroll_data.get("_scroll_id", scroll_id)
            hits = scroll_data.get("hits", {}).get("hits", [])

        cur.close()
        conn.close()

        return {
            "inserted": inserted,
            "fetched": fetched,
            "ingested": inserted,
        }

    except Exception as e:
        return {"inserted": 0, "fetched": 0, "ingested": 0, "error": str(e)}

    finally:
        if scroll_id:
            try:
                requests.delete(
                    f"{WAZUH_INDEXER_URL}/_search/scroll",
                    auth=(WAZUH_USER, WAZUH_PASSWORD),
                    json={"scroll_id": scroll_id},
                    verify=get_wazuh_verify(),
                    timeout=5,
                )
            except Exception:
                pass


@app.post("/alerts/ingest")
def ingest_alerts():
    return _ingest_wazuh_alerts()


CORRELATION_WINDOW_MINUTES = 5


def _correlate_alerts_internal():
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        cur.execute(
            """
            SELECT a.alert_id, a.timestamp, a.host, a.severity, a.source_ip
            FROM alerts a
            LEFT JOIN incident_alerts ia ON a.alert_id = ia.alert_id
            WHERE ia.alert_id IS NULL
            ORDER BY a.host, a.timestamp
            """
        )
        rows = cur.fetchall()

        groups = split_into_groups(rows, window_minutes=CORRELATION_WINDOW_MINUTES)

        incidents_created = 0
        incidents_updated = 0
        alerts_linked = 0
        created_ids = []
        updated_ids = []

        for g in groups:
            if not g:
                continue

            host = g[0][2]
            group_first_seen = min(r[1] for r in g)
            group_last_seen = max(r[1] for r in g)
            source_ip = g[0][4]

            # Check if this host's latest incident ended within 5 minutes of this group's start
            cur.execute(
                """
                SELECT incident_id, first_seen, last_seen
                FROM incidents
                WHERE host = %s
                ORDER BY last_seen DESC NULLS LAST, incident_id DESC
                LIMIT 1
                """,
                (host,),
            )
            latest_incident = cur.fetchone()

            target_incident_id = None
            if latest_incident:
                iid, inc_first, inc_last = latest_incident
                if inc_last is not None:
                    time_diff = (group_first_seen - inc_last).total_seconds()
                    if 0 <= time_diff <= (CORRELATION_WINDOW_MINUTES * 60):
                        target_incident_id = iid

            if target_incident_id is not None:
                # Link alerts to existing incident
                for r in g:
                    cur.execute(
                        "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (target_incident_id, r[0]),
                    )
                    alerts_linked += 1

                # Recompute title, severity, first_seen, last_seen from ALL linked alerts
                cur.execute(
                    """
                    SELECT MIN(a.timestamp), MAX(a.timestamp), COALESCE(MAX(a.severity), 0), COUNT(a.alert_id)
                    FROM alerts a
                    JOIN incident_alerts ia ON ia.alert_id = a.alert_id
                    WHERE ia.incident_id = %s
                    """,
                    (target_incident_id,),
                )
                all_first, all_last, max_sev, total_count = cur.fetchone()

                new_title = f"Correlated activity on {host} ({total_count} alerts)"
                new_severity = severity_label(max_sev)

                cur.execute(
                    """
                    UPDATE incidents
                    SET title = %s, severity = %s, first_seen = %s, last_seen = %s
                    WHERE incident_id = %s
                    """,
                    (new_title, new_severity, all_first, all_last, target_incident_id),
                )
                incidents_updated += 1
                updated_ids.append(target_incident_id)

            else:
                # Create a new incident
                severities = [r[3] for r in g if r[3] is not None]
                max_sev = max(severities) if severities else 0
                title = f"Correlated activity on {host} ({len(g)} alerts)"

                cur.execute(
                    """
                    INSERT INTO incidents (title, severity, host, source_ip, first_seen, last_seen, status)
                    VALUES (%s, %s, %s, %s, %s, %s, 'open')
                    RETURNING incident_id
                    """,
                    (title, severity_label(max_sev), host, source_ip, group_first_seen, group_last_seen),
                )
                new_iid = cur.fetchone()[0]
                incidents_created += 1
                created_ids.append(new_iid)

                for r in g:
                    cur.execute(
                        "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (new_iid, r[0]),
                    )
                    alerts_linked += 1

        conn.commit()
        cur.close()
        conn.close()

        return {
            "incidents_created": incidents_created,
            "incidents_updated": incidents_updated,
            "alerts_linked": alerts_linked,
            "created_ids": created_ids,
            "updated_ids": updated_ids,
        }

    except Exception as e:
        return {"incidents_created": 0, "incidents_updated": 0, "created_ids": [], "updated_ids": [], "error": str(e)}


@app.post("/incidents/correlate")
def correlate_alerts():
    with _sync_lock:
        return _correlate_alerts_internal()


def sync_wazuh_to_sentineliq(locked: bool = False):
    if not locked:
        with _sync_lock:
            return sync_wazuh_to_sentineliq(locked=True)

    ingest_result = _ingest_wazuh_alerts()
    correlate_result = _correlate_alerts_internal()
    changed_ids = sorted(set(
        (correlate_result.get("created_ids") or [])
        + (correlate_result.get("updated_ids") or [])
    ))

    result = {
        "ingest": ingest_result,
        "correlation": correlate_result,
    }
    if changed_ids:
        result["scoring"] = _score_incidents_internal(force=False, target_ids=changed_ids)
        result["explanations"] = _explain_incidents_internal(force=False, target_ids=changed_ids)
        result["mitre"] = _map_mitre_internal(force=False, target_ids=changed_ids)
        result["conformal"] = _classify_conformal_internal(force=False)
    return result


@app.post("/api/sync")
def api_sync_wazuh_to_sentineliq():
    return sync_wazuh_to_sentineliq()


def compute_incident_features(cur, incident_id):
    cur.execute(
        """
        SELECT a.severity, a.rule_id, a.source_ip, a.timestamp
        FROM incident_alerts ia
        JOIN alerts a ON ia.alert_id = a.alert_id
        WHERE ia.incident_id = %s
        """,
        (incident_id,),
    )
    rows = cur.fetchall()
    if not rows:
        return None

    severities = [r[0] for r in rows if r[0] is not None]
    rule_ids = set(r[1] for r in rows if r[1] is not None)
    source_ips = set(r[2] for r in rows if r[2] is not None)
    timestamps = [r[3] for r in rows if r[3] is not None]

    alert_count = len(rows)
    max_severity = max(severities) if severities else 0
    avg_severity = sum(severities) / len(severities) if severities else 0
    distinct_rules = len(rule_ids)
    distinct_ips = len(source_ips)
    time_span_seconds = (max(timestamps) - min(timestamps)).total_seconds() if len(timestamps) > 1 else 0

    return {
        "alert_count": alert_count,
        "max_severity": max_severity,
        "avg_severity": avg_severity,
        "distinct_rules": distinct_rules,
        "distinct_ips": distinct_ips,
        "time_span_seconds": time_span_seconds,
    }




def compute_all_incident_features(cur, incident_ids=None):
    if incident_ids is not None and len(incident_ids) == 0:
        return {}

    where_sql = "WHERE ia.incident_id = ANY(%s)" if incident_ids is not None else ""
    params = (list(incident_ids),) if incident_ids is not None else ()
    cur.execute(
        f"""
        SELECT ia.incident_id,
               COUNT(a.alert_id) AS alert_count,
               COALESCE(MAX(a.severity), 0) AS max_severity,
               COALESCE(AVG(a.severity), 0) AS avg_severity,
               COUNT(DISTINCT a.rule_id) AS distinct_rules,
               COUNT(DISTINCT a.source_ip) AS distinct_ips,
               COALESCE(EXTRACT(EPOCH FROM (MAX(a.timestamp) - MIN(a.timestamp))), 0) AS time_span_seconds
        FROM incident_alerts ia
        JOIN alerts a ON ia.alert_id = a.alert_id
        {where_sql}
        GROUP BY ia.incident_id
        ORDER BY ia.incident_id
        """,
        params,
    )
    features_by_id = {}
    for iid, alert_count, max_sev, avg_sev, distinct_rules, distinct_ips, time_span in cur.fetchall():
        features_by_id[iid] = {
            "alert_count": int(alert_count),
            "max_severity": int(max_sev),
            "avg_severity": float(avg_sev),
            "distinct_rules": int(distinct_rules),
            "distinct_ips": int(distinct_ips),
            "time_span_seconds": float(time_span),
        }
    return features_by_id


def _score_incidents_internal(force: bool = False, target_ids=None):
    try:
        with closing(get_db_connection()) as conn, conn.cursor() as cur:
            if force:
                cur.execute("SELECT incident_id FROM incidents ORDER BY incident_id")
                to_score = [r[0] for r in cur.fetchall()]
            else:
                cur.execute("SELECT incident_id FROM incidents WHERE priority_score IS NULL ORDER BY incident_id")
                missing_ids = [r[0] for r in cur.fetchall()]
                to_score = sorted(set(missing_ids) | set(target_ids or []))

            if not to_score:
                return {"scored": 0, "message": "All incidents already scored"}

            features_by_id = compute_all_incident_features(cur)
            if not features_by_id:
                return {"scored": 0, "message": "No incidents with alerts found"}

            valid_ids = sorted(features_by_id.keys())
            feature_rows = [features_by_id[iid] for iid in valid_ids]
            seed_scores = [heuristic_seed_score(f) for f in feature_rows]

            df = pd.DataFrame(feature_rows)
            model = XGBRegressor(n_estimators=50, max_depth=3, learning_rate=0.2, random_state=42)
            model.fit(df, seed_scores)
            predictions = model.predict(df)

            target_set = set(to_score)
            scored = 0
            for iid, pred in zip(valid_ids, predictions):
                if iid not in target_set:
                    continue
                cur.execute(
                    "UPDATE incidents SET priority_score = %s WHERE incident_id = %s",
                    (float(round(pred, 2)), iid),
                )
                scored += 1

            conn.commit()

        return {"scored": scored, "force": force}

    except Exception as e:
        return {"scored": 0, "error": str(e)}


@app.post("/incidents/score")
def score_incidents(force: bool = False):
    return _score_incidents_internal(force=force)


def _explain_incidents_internal(force: bool = False, target_ids=None):
    try:
        with closing(get_db_connection()) as conn, conn.cursor() as cur:
            if force:
                cur.execute("SELECT incident_id FROM incidents ORDER BY incident_id")
                to_explain = [r[0] for r in cur.fetchall()]
            else:
                cur.execute(
                    """
                    SELECT i.incident_id
                    FROM incidents i
                    LEFT JOIN shap_explanations s ON s.incident_id = i.incident_id
                    WHERE s.incident_id IS NULL
                    ORDER BY i.incident_id
                    """
                )
                missing_ids = [r[0] for r in cur.fetchall()]
                to_explain = sorted(set(missing_ids) | set(target_ids or []))

            if not to_explain:
                return {"explained": 0, "message": "All incidents already explained"}

            features_by_id = compute_all_incident_features(cur)
            if not features_by_id:
                return {"explained": 0, "message": "No incidents with alerts found"}

            valid_ids = sorted(features_by_id.keys())
            feature_rows = [features_by_id[iid] for iid in valid_ids]
            df = pd.DataFrame(feature_rows)
            seed_scores = [heuristic_seed_score(f) for f in feature_rows]

            model = XGBRegressor(n_estimators=50, max_depth=3, learning_rate=0.2, random_state=42)
            model.fit(df, seed_scores)

            target_set = set(to_explain)
            target_indices = [i for i, iid in enumerate(valid_ids) if iid in target_set]
            if not target_indices:
                return {"explained": 0, "message": "No target incidents with alerts found"}

            target_valid_ids = [valid_ids[i] for i in target_indices]
            target_df = df.iloc[target_indices]

            explainer = shap.TreeExplainer(model)
            shap_values = explainer.shap_values(target_df)

            cur.execute(
                "DELETE FROM shap_explanations WHERE incident_id = ANY(%s)",
                (target_valid_ids,),
            )

            insert_rows = []
            for i, iid in enumerate(target_valid_ids):
                for feature_name, value in zip(df.columns, shap_values[i]):
                    insert_rows.append((iid, feature_name, float(round(value, 3))))

            psycopg2.extras.execute_values(
                cur,
                "INSERT INTO shap_explanations (incident_id, feature, contribution) VALUES %s",
                insert_rows,
            )

            conn.commit()

        return {"explained": len(target_valid_ids), "force": force}

    except Exception as e:
        return {"explained": 0, "error": str(e)}


@app.post("/incidents/explain")
def explain_incidents(force: bool = False):
    return _explain_incidents_internal(force=force)
def get_incident_alert_texts(cur, incident_id):
    cur.execute(
        """
        SELECT a.description, a.rule_id
        FROM incident_alerts ia
        JOIN alerts a ON ia.alert_id = a.alert_id
        WHERE ia.incident_id = %s
        """,
        (incident_id,),
    )
    return cur.fetchall()


def _map_mitre_internal(force: bool = False, target_ids=None):
    try:
        with closing(get_db_connection()) as conn, conn.cursor() as cur:
            if force:
                cur.execute("SELECT incident_id FROM incidents ORDER BY incident_id")
                to_map = [r[0] for r in cur.fetchall()]
            elif target_ids is not None:
                to_map = sorted(set(target_ids))
            else:
                cur.execute(
                    """
                    SELECT i.incident_id
                    FROM incidents i
                    LEFT JOIN mitre_mappings m ON m.incident_id = i.incident_id
                    WHERE m.incident_id IS NULL
                    ORDER BY i.incident_id
                    """
                )
                to_map = [r[0] for r in cur.fetchall()]

            if not to_map:
                return {"mappings_created": 0, "message": "All incidents already checked"}

            cur.execute(
                """
                SELECT ia.incident_id, a.description
                FROM incident_alerts ia
                JOIN alerts a ON ia.alert_id = a.alert_id
                WHERE ia.incident_id = ANY(%s) AND a.description IS NOT NULL
                """,
                (to_map,),
            )
            descriptions_by_id = {}
            for iid, desc in cur.fetchall():
                descriptions_by_id.setdefault(iid, []).append(desc)

            cur.execute("DELETE FROM mitre_mappings WHERE incident_id = ANY(%s)", (to_map,))

            insert_rows = []
            for iid in to_map:
                matched_techniques = match_mitre(descriptions_by_id.get(iid, []))
                for tech_id, info in matched_techniques.items():
                    insert_rows.append((
                        iid,
                        tech_id,
                        info["technique_name"],
                        info["tactic"],
                        info["confidence"],
                        "; ".join(info["evidence"]),
                    ))

            if insert_rows:
                psycopg2.extras.execute_values(
                    cur,
                    """
                    INSERT INTO mitre_mappings (incident_id, technique_id, technique_name, tactic, confidence, evidence)
                    VALUES %s
                    """,
                    insert_rows,
                )

            conn.commit()

        return {"mappings_created": len(insert_rows), "incidents_checked": len(to_map), "force": force}

    except Exception as e:
        return {"mappings_created": 0, "error": str(e)}


@app.post("/incidents/map-mitre")
def map_mitre(force: bool = False):
    return _map_mitre_internal(force=force)


def get_incident_full_context(cur, incident_id):
    cur.execute(
        "SELECT incident_id, title, severity, priority_score, host, first_seen, last_seen FROM incidents WHERE incident_id = %s",
        (incident_id,),
    )
    incident = cur.fetchone()
    if not incident:
        return None

    cur.execute(
        "SELECT feature, contribution FROM shap_explanations WHERE incident_id = %s ORDER BY contribution DESC LIMIT 3",
        (incident_id,),
    )
    top_features = cur.fetchall()

    cur.execute(
        "SELECT technique_id, technique_name, tactic FROM mitre_mappings WHERE incident_id = %s",
        (incident_id,),
    )
    techniques = cur.fetchall()

    cur.execute(
        """
        SELECT a.description FROM incident_alerts ia
        JOIN alerts a ON ia.alert_id = a.alert_id
        WHERE ia.incident_id = %s LIMIT 5
        """,
        (incident_id,),
    )
    sample_alerts = [r[0] for r in cur.fetchall() if r[0]]

    return {
        "incident": incident,
        "top_features": top_features,
        "techniques": techniques,
        "sample_alerts": sample_alerts,
    }


def build_prompt(context):
    incident_id, title, severity, score, host, first_seen, last_seen = context["incident"]

    feature_text = ", ".join([f"{f} (impact: {c:+.2f})" for f, c in context["top_features"]]) or "none notable"
    technique_text = ", ".join([f"{tid} ({name})" for tid, name, tactic in context["techniques"]]) or "none identified"
    alerts_text = "\n".join([f"- {a}" for a in context["sample_alerts"]]) or "No alert details available"

    prompt = f"""You are a SOC assistant. Write a short, plain-English summary (3-4 sentences) of this security incident for an analyst. Be factual, do not invent details beyond what is given.

Incident: {title}
Severity: {severity}
Priority Score: {score}
Host: {host}
Time range: {first_seen} to {last_seen}
Top scoring factors: {feature_text}
MITRE ATT&CK techniques: {technique_text}
Sample alerts:
{alerts_text}

Write the summary now:"""
    return prompt


@app.post("/incidents/summarize")
def summarize_incidents(force: bool = False):
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        if force:
            cur.execute("SELECT incident_id FROM incidents")
        else:
            cur.execute("SELECT incident_id FROM incidents WHERE summary IS NULL OR summary = ''")
        incident_ids = [r[0] for r in cur.fetchall()]

        summarized = 0
        failed = 0

        for iid in incident_ids:
            try:
                context = get_incident_full_context(cur, iid)
                if context is None:
                    continue

                prompt = build_prompt(context)

                response = requests.post(
                    OLLAMA_URL,
                    json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
                    timeout=OLLAMA_TIMEOUT,
                )
                response.raise_for_status()
                summary_text = response.json().get("response", "").strip()

                cur.execute(
                    "UPDATE incidents SET summary = %s WHERE incident_id = %s",
                    (summary_text, iid),
                )
                conn.commit()
                summarized += 1
            except Exception:
                failed += 1
                continue

        cur.close()
        conn.close()

        return {"summarized": summarized, "failed": failed}

    except Exception as e:
        return {"summarized": 0, "error": str(e)}


SEVERITY_CLASSES = ["Low", "Medium", "High", "Critical"]
ALPHA = 0.10  # 90% marginal coverage target

# Deliberately exclude max_severity / avg_severity — using them would leak
# the label directly into the features, since the label IS derived from
# max_severity. Only structural/behavioral features are used as inputs.
CLASSIFICATION_FEATURES = ["alert_count", "distinct_rules", "distinct_ips", "time_span_seconds"]


def _classify_conformal_internal(force: bool = False):
    try:
        with closing(get_db_connection()) as conn, conn.cursor() as cur:
            features_by_id = compute_all_incident_features(cur)
            if not features_by_id:
                return {"classified": 0, "message": "No incidents with alerts found."}

            cur.execute(
                """
                SELECT incident_id, prediction_set, ai_confidence_scores, conformal_threshold
                FROM incidents
                ORDER BY incident_id
                """
            )
            state_by_id = {
                iid: (pred_set, conf_scores, threshold)
                for iid, pred_set, conf_scores, threshold in cur.fetchall()
            }

            valid_ids = sorted(features_by_id.keys())
            feature_rows = [features_by_id[iid] for iid in valid_ids]
            labels = [severity_label(feats["max_severity"]) for feats in feature_rows]

            n = len(valid_ids)
            if n < 12:
                return {
                    "classified": 0,
                    "message": f"Need at least 12 incidents for LOO conformal calibration (current: {n}).",
                }

            unique_classes = set(labels)
            if len(unique_classes) < 2:
                return {
                    "classified": 0,
                    "message": f"Need at least 2 distinct severity classes to calibrate classifier (found only: {list(unique_classes)}).",
                }

            full_df = pd.DataFrame(feature_rows)
            df = full_df[CLASSIFICATION_FEATURES]  # leakage-free features only
            class_to_idx = {c: i for i, c in enumerate(SEVERITY_CLASSES)}
            y_idx = np.array([class_to_idx[c] for c in labels])

            unclassified_indices = [
                i for i, iid in enumerate(valid_ids)
                if force or state_by_id.get(iid, (None, None, None))[0] is None
            ]
            if not unclassified_indices:
                return {
                    "classified": 0,
                    "abstained": 0,
                    "method": "incremental (skipped — all incidents classified)",
                    "message": "All incidents already have prediction sets.",
                }

            settled_indices = [
                i for i, iid in enumerate(valid_ids)
                if (
                    state_by_id.get(iid, (None, None, None))[0] is not None
                    and isinstance(state_by_id.get(iid, (None, None, None))[1], dict)
                    and state_by_id.get(iid, (None, None, None))[2] is not None
                )
            ]
            settled_classes = {labels[i] for i in settled_indices}

            if not force and len(settled_indices) >= 12 and len(settled_classes) >= 2:
                # Incremental out-of-sample mode: 1 model fit on settled incidents instead of O(n^2) LOO.
                nonconformity_scores = np.array([
                    1.0 - float(state_by_id[valid_ids[i]][1].get(labels[i], 0.0))
                    for i in settled_indices
                ])
                n_cal = len(settled_indices)
                q_level = min(1.0, np.ceil((n_cal + 1) * (1 - ALPHA)) / n_cal)
                q = float(np.quantile(nonconformity_scores, q_level, method="higher"))

                model = XGBClassifier(
                    n_estimators=30,
                    max_depth=2,
                    learning_rate=0.2,
                    objective="multi:softprob",
                    num_class=len(SEVERITY_CLASSES),
                    eval_metric="mlogloss",
                    random_state=42,
                )
                model.fit(df.iloc[settled_indices], y_idx[settled_indices])
                probs_new = model.predict_proba(df.iloc[unclassified_indices])

                target_pairs = [
                    (valid_ids[idx], probs_new[pos])
                    for pos, idx in enumerate(unclassified_indices)
                ]
                method = "incremental (out-of-sample vs settled calibration set)"
            else:
                # Full Leave-One-Out (LOO) calibration across all incidents.
                p_loo = np.zeros((n, len(SEVERITY_CLASSES)))
                for i in range(n):
                    train_idx = [j for j in range(n) if j != i]
                    y_train = y_idx[train_idx]
                    if len(np.unique(y_train)) < 2:
                        p_loo[i] = np.ones(len(SEVERITY_CLASSES)) / len(SEVERITY_CLASSES)
                        continue
                    loo_model = XGBClassifier(
                        n_estimators=30,
                        max_depth=2,
                        learning_rate=0.2,
                        objective="multi:softprob",
                        num_class=len(SEVERITY_CLASSES),
                        eval_metric="mlogloss",
                        random_state=42,
                    )
                    loo_model.fit(df.iloc[train_idx], y_train)
                    p_loo[i] = loo_model.predict_proba(df.iloc[[i]])[0]

                nonconformity_scores = np.array([1.0 - p_loo[i, y_idx[i]] for i in range(n)])
                q_level = min(1.0, np.ceil((n + 1) * (1 - ALPHA)) / n)
                q = float(np.quantile(nonconformity_scores, q_level, method="higher"))

                target_pairs = [(valid_ids[i], p_loo[i]) for i in range(n)]
                method = "leave-one-out (out-of-sample)"

            classified = 0
            abstained_count = 0
            for iid, probs in target_pairs:
                pred_set_indices = [c for c in range(len(SEVERITY_CLASSES)) if (1.0 - probs[c]) <= q]
                if not pred_set_indices:
                    pred_set_indices = [int(np.argmax(probs))]
                pred_set = [SEVERITY_CLASSES[c] for c in pred_set_indices]
                abstained = len(pred_set) != 1
                if abstained:
                    abstained_count += 1
                confidence_scores = {
                    SEVERITY_CLASSES[c]: round(float(probs[c]), 3)
                    for c in range(len(SEVERITY_CLASSES))
                }
                cur.execute(
                    """
                    UPDATE incidents
                    SET prediction_set = %s,
                        ai_abstained = %s,
                        ai_confidence_scores = %s,
                        conformal_threshold = %s
                    WHERE incident_id = %s
                    """,
                    (
                        ", ".join(pred_set),
                        abstained,
                        psycopg2.extras.Json(confidence_scores),
                        round(q, 3),
                        iid,
                    ),
                )
                classified += 1

            conn.commit()

        return {
            "classified": classified,
            "abstained": abstained_count,
            "conformal_threshold": round(q, 3),
            "alpha": ALPHA,
            "method": method,
            "force": force,
            "message": "Conformal classification complete.",
        }

    except Exception as e:
        return {"classified": 0, "error": str(e)}


@app.post("/incidents/classify-conformal")
def classify_conformal(force: bool = False):
    return _classify_conformal_internal(force=force)


def _isoformat(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _severity_from_level(level):
    if isinstance(level, str):
        normalized = level.strip().lower()
        if normalized in {"critical", "high", "medium", "low"}:
            return normalized
        try:
            level = int(level)
        except ValueError:
            return "low"

    if level is None:
        return "low"
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


def _frontend_status(status):
    normalized = (status or "open").strip().lower().replace(" ", "_")
    if normalized == "open":
        return "new"
    if normalized == "in_progress":
        return "investigating"
    if normalized in {"new", "triaged", "investigating", "escalated", "false_positive", "closed"}:
        return normalized
    return "new"


def _check_http_component(url, name, auth=None):
    display_name = {
        "wazuh": "Wazuh Indexer",
        "ollama": "Ollama (Local LLM)",
    }.get(name, name.capitalize())

    if not url:
        return {
            "key": name,
            "name": display_name,
            "state": "disconnected",
            "detail": "Not configured.",
            "latency_ms": None,
        }

    started = datetime.now(timezone.utc)
    try:
        response = requests.get(url, auth=auth, verify=get_wazuh_verify(), timeout=2)
        response.raise_for_status()
    except requests.RequestException as exc:
        return {
            "key": name,
            "name": display_name,
            "state": "disconnected",
            "detail": f"{type(exc).__name__}: service did not respond successfully.",
            "latency_ms": round((datetime.now(timezone.utc) - started).total_seconds() * 1000, 1),
        }

    return {
        "key": name,
        "name": display_name,
        "state": "connected",
        "detail": "Service is reachable.",
        "latency_ms": round((datetime.now(timezone.utc) - started).total_seconds() * 1000, 1),
    }


@app.get("/api/health")
def api_health():
    components = [
        {
            "key": "fastapi",
            "name": "SentinelIQ FastAPI",
            "role": "Ingestion, correlation, triage orchestration",
            "state": "connected",
            "detail": "Health endpoint is responding.",
            "latency_ms": 0,
        },
        {
            "key": "xgboost",
            "name": "XGBoost model",
            "role": "Incident priority prediction",
            "state": "loaded",
            "detail": "Model library is loaded.",
            "latency_ms": None,
        },
        {
            "key": "shap",
            "name": "SHAP explainer",
            "role": "Explains the XGBoost prediction",
            "state": "loaded",
            "detail": "SHAP library is loaded.",
            "latency_ms": None,
        },
    ]

    started = datetime.now(timezone.utc)
    try:
        with closing(get_db_connection()) as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        components.append({
            "key": "postgres",
            "name": "PostgreSQL",
            "role": "Persists processed incidents and related data",
            "state": "connected",
            "detail": "Database is reachable.",
            "latency_ms": round((datetime.now(timezone.utc) - started).total_seconds() * 1000, 1),
        })
    except psycopg2.Error as exc:
        components.append({
            "key": "postgres",
            "name": "PostgreSQL",
            "role": "Persists processed incidents and related data",
            "state": "disconnected",
            "detail": f"{type(exc).__name__}: database is unavailable.",
            "latency_ms": round((datetime.now(timezone.utc) - started).total_seconds() * 1000, 1),
        })

    components.append(_check_http_component(
        WAZUH_INDEXER_URL,
        "wazuh",
        auth=(WAZUH_USER, WAZUH_PASSWORD) if WAZUH_USER and WAZUH_PASSWORD else None,
    ))
    components.append(_check_http_component(
        OLLAMA_URL.replace("/api/generate", "/api/tags"),
        "ollama",
    ))
    components.append({
        "key": "frontend",
        "name": "React frontend",
        "role": "SOC analyst interface",
        "state": "online",
        "detail": "Backend API is responding to the dashboard.",
        "latency_ms": None,
    })

    degraded = any(component["state"] in {"disconnected", "unavailable"} for component in components)
    return {
        "status": "degraded" if degraded else "ok",
        "environment": os.getenv("ENVIRONMENT", "LAB"),
        "demo_mode": False,
        "components": components,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/alerts")
def api_list_alerts(range: Optional[str] = None, time_range: Optional[str] = None):
    window = range or time_range
    where_sql = ""
    if window == "24h":
        where_sql = "WHERE a.timestamp >= CURRENT_TIMESTAMP - INTERVAL '24 hours'"
    elif window == "7d":
        where_sql = "WHERE a.timestamp >= CURRENT_TIMESTAMP - INTERVAL '7 days'"
    elif window == "30d":
        where_sql = "WHERE a.timestamp >= CURRENT_TIMESTAMP - INTERVAL '30 days'"

    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT a.alert_id, a.timestamp, a.rule_id, a.severity, a.host,
                   a.source_ip, a.destination_ip, a.description, a.raw_json,
                   ia.incident_id
            FROM alerts a
            LEFT JOIN incident_alerts ia ON ia.alert_id = a.alert_id
            {where_sql}
            ORDER BY a.timestamp DESC, a.alert_id DESC
            """
        )
        rows = cur.fetchall()

    alerts = []
    for row in rows:
        raw = row[8] or {}
        data = raw.get("data") or {}
        user = raw.get("user") or {}
        alerts.append({
            "id": str(row[0]),
            "timestamp": _isoformat(row[1]),
            "rule_id": str(row[2] or ""),
            "rule_description": row[7] or "",
            "rule_level": row[3] or 0,
            "severity": _severity_from_level(row[3]),
            "agent": row[4] or "unknown",
            "host": row[4] or "unknown",
            "source_ip": row[5],
            "destination_ip": row[6],
            "username": data.get("srcuser") or user.get("name"),
            "event_type": raw.get("event_type") or (raw.get("event") or {}).get("type") or "unknown",
            "correlation_status": "part_of_incident" if row[9] is not None else "uncorrelated",
            "incident_id": str(row[9]) if row[9] is not None else None,
            "raw": raw,
        })
    return alerts



@app.get("/api/incidents")
def api_list_incidents():
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.incident_id, i.title, i.severity, i.status, i.priority_score,
                   i.first_seen, i.last_seen, i.host, i.source_ip,
                   i.assigned_analyst, COUNT(DISTINCT ia.alert_id),
                   COALESCE(
                       ARRAY_AGG(DISTINCT m.technique_id)
                           FILTER (WHERE m.technique_id IS NOT NULL),
                       ARRAY[]::varchar[]
                   ),
                   i.ai_abstained, i.prediction_set, i.summary
            FROM incidents i
            LEFT JOIN incident_alerts ia ON ia.incident_id = i.incident_id
            LEFT JOIN mitre_mappings m ON m.incident_id = i.incident_id
            GROUP BY i.incident_id
            ORDER BY i.priority_score DESC NULLS LAST, i.last_seen DESC NULLS LAST
            """
        )
        rows = cur.fetchall()

    return [
        {
            "id": str(row[0]),
            "title": row[1],
            "severity": _severity_from_level(row[2]),
            "status": _frontend_status(row[3]),
            "priority_score": float(row[4] or 0),
            "ml_prediction": None,
            "alert_count": row[10],
            "first_seen": _isoformat(row[5]),
            "last_seen": _isoformat(row[6]),
            "host": row[7] or "unknown",
            "source_ip": row[8],
            "mitre_techniques": row[11],
            "assigned_analyst": row[9],
            "correlation_group": None,
            "summary": _incident_summary_payload(row[14], row[6]),
            "notes": [],
            "ai_abstained": row[12],
            "prediction_set": row[13],
        }
        for row in rows
    ]


def _incident_summary_payload(summary_text, last_seen):
    if summary_text is None or not str(summary_text).strip():
        return None
    return {
        "text": summary_text,
        "provider": "ollama",
        "model": "llama3",
        "generated_at": _isoformat(last_seen),
    }


def _incident_notes_payload(cur, incident_id):
    cur.execute(
        """
        SELECT feedback_id, analyst, action, comment, timestamp
        FROM analyst_feedback
        WHERE incident_id = %s
        ORDER BY timestamp ASC
        """,
        (incident_id,),
    )
    notes = []
    for feedback_id, analyst, action, comment, timestamp in cur.fetchall():
        notes.append({
            "id": str(feedback_id),
            "author": analyst or "unassigned",
            "body": comment or "",
            "analyst": analyst or "unassigned",
            "action": action if action in {"confirmed", "dismissed"} else "confirmed",
            "comment": comment,
            "created_at": _isoformat(timestamp),
        })
    return notes


@app.get("/api/incidents/{incident_id}")
def api_get_incident(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.incident_id, i.title, i.severity, i.status, i.priority_score,
                   i.first_seen, i.last_seen, i.host, i.source_ip,
                   i.assigned_analyst, i.summary,
                   COALESCE(i.ai_abstained, false), i.prediction_set,
                   COUNT(DISTINCT ia.alert_id) AS alert_count,
                   COALESCE(ARRAY_AGG(DISTINCT m.technique_id)
                       FILTER (WHERE m.technique_id IS NOT NULL), ARRAY[]::varchar[]) AS techniques
            FROM incidents i
            LEFT JOIN incident_alerts ia ON ia.incident_id = i.incident_id
            LEFT JOIN mitre_mappings m ON m.incident_id = i.incident_id
            WHERE i.incident_id = %s
            GROUP BY i.incident_id
            """,
            (incident_id,),
        )
        row = cur.fetchone()
        if row is None:
            return {"detail": "Incident not found"}

        notes = _incident_notes_payload(cur, incident_id)
        techniques = list(row[14] or []) if row[14] is not None else []
        summary = _incident_summary_payload(row[10], row[5])

        return {
            "id": str(row[0]),
            "title": row[1],
            "severity": _severity_from_level(row[2]),
            "status": _frontend_status(row[3]),
            "priority_score": float(row[4] or 0),
            "ml_prediction": None,
            "alert_count": row[13] or 0,
            "first_seen": _isoformat(row[5]),
            "last_seen": _isoformat(row[6]),
            "host": row[7] or "unknown",
            "source_ip": row[8],
            "mitre_techniques": techniques,
            "assigned_analyst": row[9],
            "correlation_group": None,
            "summary": summary,
            "notes": notes,
            "ai_abstained": row[11],
            "prediction_set": row[12],
        }


@app.get("/api/incidents/{incident_id}/alerts")
def api_get_incident_alerts(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.alert_id, a.timestamp, a.rule_id, a.severity, a.host,
                   a.source_ip, a.destination_ip, a.description,
                   a.raw_json, a.wazuh_alert_id
            FROM incident_alerts ia
            JOIN alerts a ON ia.alert_id = a.alert_id
            WHERE ia.incident_id = %s
            ORDER BY a.timestamp ASC, a.alert_id ASC
            """,
            (incident_id,),
        )
        rows = cur.fetchall()

    alerts = []
    for alert_id, timestamp, rule_id, severity, host, source_ip, destination_ip, description, raw_json, wazuh_alert_id in rows:
        raw = raw_json or {}
        alerts.append({
            "id": str(alert_id),
            "timestamp": _isoformat(timestamp),
            "rule_id": str(rule_id or ""),
            "rule_description": description or "",
            "rule_level": int(severity or 0),
            "severity": _severity_from_level(severity),
            "agent": host or "unknown",
            "host": host or "unknown",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "username": (raw.get("data") or {}).get("srcuser") or (raw.get("user") or {}).get("name"),
            "event_type": raw.get("event_type") or (raw.get("event") or {}).get("type") or "unknown",
            "correlation_status": "part_of_incident",
            "incident_id": str(incident_id),
            "raw": raw,
        })
    return alerts


@app.get("/api/incidents/{incident_id}/explanation")
def api_get_incident_explanation(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT incident_id, severity, priority_score FROM incidents WHERE incident_id = %s",
            (incident_id,),
        )
        incident = cur.fetchone()
        if incident is None:
            return None

        cur.execute(
            "SELECT feature, contribution FROM shap_explanations WHERE incident_id = %s ORDER BY ABS(contribution) DESC, feature ASC",
            (incident_id,),
        )
        shap_rows = cur.fetchall()

    if not shap_rows:
        return None

    incident_severity = _severity_from_level(incident[1])
    shap_values = []
    feature_rows = []
    for feature, contribution in shap_rows:
        label = feature.replace("_", " ").title()
        shap_values.append({
            "feature": feature,
            "label": label,
            "contribution": float(contribution),
        })
        feature_rows.append({
            "key": feature,
            "label": label,
            "value": float(contribution),
            "description": f"SHAP contribution for {label}.",
        })

    return {
        "model": "XGBoost",
        "model_version": None,
        "prediction": incident_severity,
        "priority_score": float(incident[2] or 0),
        "base_value": None,
        "features": feature_rows,
        "shap_values": shap_values,
    }


@app.get("/api/incidents/{incident_id}/mitre")
def api_get_incident_mitre(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT technique_id, technique_name, tactic, evidence, confidence
            FROM mitre_mappings
            WHERE incident_id = %s
            ORDER BY technique_id ASC
            """,
            (incident_id,),
        )
        rows = cur.fetchall()

    return [
        {
            "technique_id": row[0],
            "name": row[1],
            "tactic": row[2],
            "evidence": row[3],
            "confidence": float(row[4]) if row[4] is not None else None,
        }
        for row in rows
    ]


@app.get("/api/incidents/{incident_id}/correlation")
def api_get_incident_correlation(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.alert_id, a.timestamp, a.host, a.source_ip, a.raw_json
            FROM incident_alerts ia
            JOIN alerts a ON ia.alert_id = a.alert_id
            WHERE ia.incident_id = %s
            ORDER BY a.timestamp ASC, a.alert_id ASC
            """,
            (incident_id,),
        )
        rows = cur.fetchall()
        if not rows:
            return None

        first_seen = min(r[1] for r in rows)
        last_seen = max(r[1] for r in rows)
        hosts = sorted({r[2] for r in rows if r[2]})
        source_ips = sorted({r[3] for r in rows if r[3]})
        window_minutes = max(5, int((last_seen - first_seen).total_seconds() // 60) or 5)
        chain = []
        for index, (alert_id, timestamp, host, source_ip, raw_json) in enumerate(rows[:6], start=1):
            raw = raw_json or {}
            chain.append({
                "stage": f"Alert {index}" if index == 1 else "Linked event",
                "event_type": raw.get("event_type") or (raw.get("event") or {}).get("type") or "unknown",
                "alert_ids": [str(alert_id)],
                "at": _isoformat(timestamp),
            })

        reasons = [
            {"label": "Alert window", "detail": f"{len(rows)} alerts correlated within a {window_minutes}-minute window."},
            {"label": "Affected host", "detail": f"Host(s): {', '.join(hosts) if hosts else 'unknown'}"},
            {"label": "Source IPs", "detail": f"Source IP(s): {', '.join(source_ips) if source_ips else 'unknown'}"},
        ]

    return {
        "id": str(incident_id),
        "incident_id": str(incident_id),
        "alert_count": len(rows),
        "window_minutes": window_minutes,
        "first_seen": _isoformat(first_seen),
        "last_seen": _isoformat(last_seen),
        "hosts": hosts,
        "source_ips": source_ips,
        "reasons": reasons,
        "chain": chain,
    }


@app.get("/api/incidents/{incident_id}/feedback")
@app.get("/incidents/{incident_id}/feedback")
def api_get_incident_feedback(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT feedback_id, analyst, action, comment, timestamp
            FROM analyst_feedback
            WHERE incident_id = %s
            ORDER BY timestamp ASC
            """,
            (incident_id,),
        )
        rows = cur.fetchall()

    return [
        {
            "id": str(row[0]),
            "analyst": row[1] or "unknown",
            "action": row[2] if row[2] in {"confirmed", "dismissed"} else "confirmed",
            "comment": row[3],
            "created_at": _isoformat(row[4]),
        }
        for row in rows
    ]


@app.get("/api/analytics")
def api_analytics():
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM alerts")
        total_alerts = cur.fetchone()[0] or 0

        cur.execute("SELECT COUNT(*) FROM incident_alerts")
        correlated_alert_links = cur.fetchone()[0] or 0

        cur.execute("SELECT COUNT(*) FROM incidents")
        total_incidents = cur.fetchone()[0] or 0

        cur.execute("SELECT COUNT(*) FROM incidents WHERE LOWER(status) = 'false_positive'")
        false_positive_count = cur.fetchone()[0] or 0

        cur.execute(
            """
            SELECT to_char(gs.day, 'YYYY-MM-DD') AS day, COUNT(a.alert_id) AS alerts
            FROM generate_series(CURRENT_DATE - INTERVAL '6 days', CURRENT_DATE, INTERVAL '1 day') AS gs(day)
            LEFT JOIN alerts a ON DATE(a.timestamp) = gs.day
            GROUP BY gs.day
            ORDER BY gs.day
            """
        )
        alerts_per_day = [{"day": row[0], "alerts": int(row[1])} for row in cur.fetchall()]

        cur.execute(
            """
            SELECT to_char(gs.day, 'YYYY-MM-DD') AS day, COUNT(i.incident_id) AS incidents
            FROM generate_series(CURRENT_DATE - INTERVAL '6 days', CURRENT_DATE, INTERVAL '1 day') AS gs(day)
            LEFT JOIN incidents i ON DATE(i.first_seen) = gs.day
            GROUP BY gs.day
            ORDER BY gs.day
            """
        )
        incidents_per_day = [{"day": row[0], "incidents": int(row[1])} for row in cur.fetchall()]

        cur.execute(
            """
            SELECT LOWER(severity), COUNT(*)
            FROM incidents
            GROUP BY LOWER(severity)
            """
        )
        severity_counts = {row[0]: int(row[1]) for row in cur.fetchall()}

    correlation_rate = (correlated_alert_links / total_alerts) if total_alerts else None
    false_positive_rate = (false_positive_count / total_incidents) if total_incidents else None

    return {
        "alerts_per_day": alerts_per_day,
        "incidents_per_day": incidents_per_day,
        "severity_distribution": [
            {"severity": severity, "count": severity_counts.get(severity, 0)}
            for severity in ("critical", "high", "medium", "low")
        ],
        "correlation_rate": float(correlation_rate) if correlation_rate is not None else None,
        "false_positive_rate": float(false_positive_rate) if false_positive_rate is not None else None,
        "triage_time_minutes": None,
    }


@app.post("/api/incidents/{incident_id}/feedback")
@app.post("/incidents/{incident_id}/feedback")
def api_submit_incident_feedback(incident_id: int, payload: dict):
    action = (payload or {}).get("action")
    if action not in {"confirmed", "dismissed"}:
        raise HTTPException(status_code=400, detail="Feedback action must be 'confirmed' or 'dismissed'")

    analyst = (payload or {}).get("analyst") or "unknown"
    comment = (payload or {}).get("comment")

    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO analyst_feedback (incident_id, analyst, action, comment, timestamp)
            VALUES (%s, %s, %s, %s, NOW())
            RETURNING feedback_id, analyst, action, comment, timestamp
            """,
            (incident_id, analyst, action, comment),
        )
        row = cur.fetchone()
        if action == "dismissed":
            cur.execute(
                "UPDATE incidents SET status = 'false_positive' WHERE incident_id = %s",
                (incident_id,),
            )
        elif action == "confirmed":
            cur.execute(
                "UPDATE incidents SET status = 'investigating' WHERE incident_id = %s AND (status = 'open' OR status = 'new')",
                (incident_id,),
            )
        conn.commit()

    return {
        "id": str(row[0]),
        "analyst": row[1] or "unknown",
        "action": row[2] if row[2] in {"confirmed", "dismissed"} else "confirmed",
        "comment": row[3],
        "created_at": _isoformat(row[4]),
    }


@app.patch("/api/incidents/{incident_id}/status")
@app.patch("/incidents/{incident_id}/status")
@app.post("/api/incidents/{incident_id}/status")
@app.post("/incidents/{incident_id}/status")
def api_update_incident_status(incident_id: int, payload: dict):
    status = (payload or {}).get("status")
    if not status:
        raise HTTPException(status_code=400, detail="Missing status")

    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE incidents SET status = %s WHERE incident_id = %s RETURNING incident_id",
            (status, incident_id),
        )
        if cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        if status == "false_positive":
            cur.execute(
                """
                INSERT INTO analyst_feedback (incident_id, analyst, action, comment, timestamp)
                VALUES (%s, %s, 'dismissed', 'Marked as false positive by analyst', NOW())
                """,
                (incident_id, (payload or {}).get("analyst", "analyst")),
            )
        elif status == "closed":
            cur.execute(
                """
                INSERT INTO analyst_feedback (incident_id, analyst, action, comment, timestamp)
                VALUES (%s, %s, 'confirmed', 'Incident closed by analyst', NOW())
                """,
                (incident_id, (payload or {}).get("analyst", "analyst")),
            )
        conn.commit()

    return api_get_incident(incident_id)


@app.post("/api/incidents/{incident_id}/notes")
@app.post("/incidents/{incident_id}/notes")
def api_add_incident_note(incident_id: int, payload: dict):
    body = (payload or {}).get("body") or ""
    author = (payload or {}).get("author") or "analyst"
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO analyst_feedback (incident_id, analyst, action, comment, timestamp)
            VALUES (%s, %s, 'confirmed', %s, NOW())
            """,
            (incident_id, author, body),
        )
        conn.commit()
    return api_get_incident(incident_id)


@app.post("/api/incidents/{incident_id}/assign")
@app.post("/incidents/{incident_id}/assign")
def api_assign_incident(incident_id: int, payload: dict):
    analyst = (payload or {}).get("analyst") or "unassigned"
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE incidents SET assigned_analyst = %s WHERE incident_id = %s RETURNING incident_id",
            (analyst, incident_id),
        )
        if cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.commit()
    return api_get_incident(incident_id)


@app.post("/api/incidents/{incident_id}/summary")
@app.post("/incidents/{incident_id}/summary")
def api_regenerate_incident_summary(incident_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        context = get_incident_full_context(cur, incident_id)
        if context:
            prompt = build_prompt(context)
            try:
                resp = requests.post(
                    OLLAMA_URL,
                    json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
                    timeout=OLLAMA_TIMEOUT,
                )
                if resp.status_code == 200:
                    summary_text = resp.json().get("response", "").strip()
                    if summary_text:
                        cur.execute(
                            "UPDATE incidents SET summary = %s WHERE incident_id = %s",
                            (summary_text, incident_id),
                        )
                        conn.commit()
            except Exception:
                pass
    return api_get_incident(incident_id)


@app.get("/api/alerts/{alert_id}")
@app.get("/alerts/{alert_id}")
def api_get_alert(alert_id: int):
    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.alert_id, a.timestamp, a.rule_id, a.severity, a.host,
                   a.source_ip, a.destination_ip, a.description, a.raw_json,
                   ia.incident_id
            FROM alerts a
            LEFT JOIN incident_alerts ia ON ia.alert_id = a.alert_id
            WHERE a.alert_id = %s
            """,
            (alert_id,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")

        raw = row[8] or {}
        data = raw.get("data") or {}
        user = raw.get("user") or {}
        return {
            "id": str(row[0]),
            "timestamp": _isoformat(row[1]),
            "rule_id": str(row[2] or ""),
            "rule_description": row[7] or "",
            "rule_level": row[3] or 0,
            "severity": _severity_from_level(row[3]),
            "agent": row[4] or "unknown",
            "host": row[4] or "unknown",
            "source_ip": row[5],
            "destination_ip": row[6],
            "username": data.get("srcuser") or user.get("name"),
            "event_type": raw.get("event_type") or (raw.get("event") or {}).get("type") or "unknown",
            "correlation_status": "part_of_incident" if row[9] is not None else "uncorrelated",
            "incident_id": str(row[9]) if row[9] is not None else None,
            "raw": raw,
        }


@app.get("/api/dashboard/metrics")
def api_dashboard_metrics(range: Optional[str] = None, time_range: Optional[str] = None):
    window = range or time_range or "24h"
    if window == "7d":
        interval_expr = "INTERVAL '7 days'"
        trunc_unit = "day"
        fmt = "%b %d"
    elif window == "30d":
        interval_expr = "INTERVAL '30 days'"
        trunc_unit = "day"
        fmt = "%b %d"
    else:
        window = "24h"
        interval_expr = "INTERVAL '24 hours'"
        trunc_unit = "hour"
        fmt = "%H:%M"

    with closing(get_db_connection()) as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                COUNT(*) FILTER (WHERE LOWER(severity) = 'critical'),
                COUNT(*) FILTER (WHERE LOWER(severity) = 'high'),
                COUNT(*) FILTER (WHERE LOWER(status) NOT IN ('closed', 'false_positive'))
            FROM incidents
            """
        )
        critical_incidents, high_incidents, open_incidents = cur.fetchone()

        cur.execute(
            "SELECT COUNT(*) FROM alerts WHERE timestamp >= CURRENT_DATE"
        )
        alerts_today = cur.fetchone()[0]

        cur.execute(
            f"SELECT COUNT(*) FROM alerts WHERE timestamp >= CURRENT_TIMESTAMP - {interval_expr}"
        )
        alerts_in_range = cur.fetchone()[0]

        cur.execute(
            """
            SELECT COUNT(DISTINCT i.incident_id)
            FROM incidents i
            JOIN incident_alerts ia ON ia.incident_id = i.incident_id
            """
        )
        correlated_incidents = cur.fetchone()[0]

        cur.execute(
            f"""
            SELECT COUNT(DISTINCT a.alert_id) FILTER (WHERE ia.incident_id IS NOT NULL),
                   COUNT(DISTINCT a.alert_id) FILTER (WHERE ia.incident_id IS NULL)
            FROM alerts a
            LEFT JOIN incident_alerts ia ON ia.alert_id = a.alert_id
            WHERE a.timestamp >= CURRENT_TIMESTAMP - {interval_expr}
            """
        )
        correlated_alerts, uncorrelated_alerts = cur.fetchone()
        if (correlated_alerts or 0) == 0 and (uncorrelated_alerts or 0) == 0:
            cur.execute(
                """
                SELECT COUNT(DISTINCT a.alert_id) FILTER (WHERE ia.incident_id IS NOT NULL),
                       COUNT(DISTINCT a.alert_id) FILTER (WHERE ia.incident_id IS NULL)
                FROM alerts a
                LEFT JOIN incident_alerts ia ON ia.alert_id = a.alert_id
                """
            )
            correlated_alerts, uncorrelated_alerts = cur.fetchone()

        cur.execute(
            f"""
            SELECT date_trunc('{trunc_unit}', timestamp), COUNT(*)
            FROM alerts
            WHERE timestamp >= CURRENT_TIMESTAMP - {interval_expr}
            GROUP BY 1
            ORDER BY 1
            """
        )
        time_buckets = {
            row[0]: {"bucket": row[0].strftime(fmt), "alerts": row[1], "incidents": 0}
            for row in cur.fetchall()
        }

        cur.execute(
            f"""
            SELECT date_trunc('{trunc_unit}', first_seen), COUNT(*)
            FROM incidents
            WHERE first_seen >= CURRENT_TIMESTAMP - {interval_expr}
            GROUP BY 1
            """
        )
        for bucket, count in cur.fetchall():
            time_buckets.setdefault(
                bucket,
                {"bucket": bucket.strftime(fmt), "alerts": 0, "incidents": 0},
            )["incidents"] = count

        cur.execute(
            """
            SELECT LOWER(severity), COUNT(*)
            FROM incidents
            GROUP BY LOWER(severity)
            """
        )
        severity_counts = dict(cur.fetchall())

        cur.execute(
            f"""
            SELECT host, COUNT(*)
            FROM alerts
            WHERE host IS NOT NULL AND timestamp >= CURRENT_TIMESTAMP - {interval_expr}
            GROUP BY host
            ORDER BY COUNT(*) DESC
            LIMIT 5
            """
        )
        top_hosts = [{"host": host, "alerts": count} for host, count in cur.fetchall()]
        if not top_hosts:
            cur.execute(
                """
                SELECT host, COUNT(*)
                FROM alerts
                WHERE host IS NOT NULL
                GROUP BY host
                ORDER BY COUNT(*) DESC
                LIMIT 5
                """
            )
            top_hosts = [{"host": host, "alerts": count} for host, count in cur.fetchall()]

        cur.execute(
            f"""
            SELECT source_ip, COUNT(*)
            FROM alerts
            WHERE source_ip IS NOT NULL AND timestamp >= CURRENT_TIMESTAMP - {interval_expr}
            GROUP BY source_ip
            ORDER BY COUNT(*) DESC
            LIMIT 5
            """
        )
        top_source_ips = [{"source_ip": source_ip, "alerts": count} for source_ip, count in cur.fetchall()]

        cur.execute(
            """
            SELECT technique_id, technique_name, COUNT(*)
            FROM mitre_mappings
            GROUP BY technique_id, technique_name
            ORDER BY COUNT(*) DESC
            LIMIT 10
            """
        )
        mitre_distribution = [
            {"technique_id": technique_id, "name": name or technique_id, "count": count}
            for technique_id, name, count in cur.fetchall()
        ]

    return {
        "time_range": window,
        "critical_incidents": critical_incidents,
        "high_incidents": high_incidents,
        "open_incidents": open_incidents,
        "alerts_today": alerts_today,
        "alerts_in_range": alerts_in_range,
        "correlated_incidents": correlated_incidents,
        "avg_triage_minutes": None,
        "alerts_over_time": [time_buckets[key] for key in sorted(time_buckets)],
        "incidents_by_severity": [
            {"severity": severity, "count": severity_counts.get(severity, 0)}
            for severity in ("critical", "high", "medium", "low")
        ],
        "correlation_ratio": {
            "correlated": correlated_alerts or 0,
            "uncorrelated": uncorrelated_alerts or 0,
        },
        "top_hosts": top_hosts,
        "top_source_ips": top_source_ips,
        "mitre_distribution": mitre_distribution,
    }