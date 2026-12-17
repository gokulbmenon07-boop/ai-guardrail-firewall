import csv
import io
import time
import uuid
from pathlib import Path
from typing import List, Optional
import httpx
from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from database import init_db, get_tenant_by_key, log_request, SessionLocal, AuditLog
from scanners import PIIScanner, InjectionScanner, OutputScanner
from rate_limiter import HybridRateLimiter
from alerts import send_security_alert

app = FastAPI(
    title="Enterprise AI Guardrail Firewall",
    description="Zero-Trust Bidirectional AI Security Gateway with OpenAI-compatible proxy",
    version="3.0.0"
)

# Allow other websites to connect to the firewall API from the browser (CORS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Replace "*" with specific domains (e.g. ["https://yoursite.com"]) in production
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize DB, Scanners & Distributed Rate Limiter
init_db()
pii_scanner = PIIScanner()
injection_scanner = InjectionScanner(use_tier2=False)  # Set True if DeBERTa is downloaded
output_scanner = OutputScanner()
rate_limiter = HybridRateLimiter(max_requests_per_min=30, local_concurrency=5)

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "qwen3.5:4b"

# --- Request Schemas ---
class PromptRequest(BaseModel):
    prompt: str

class ChatMessage(BaseModel):
    role: str
    content: str

class OpenAIChatRequest(BaseModel):
    model: Optional[str] = OLLAMA_MODEL
    messages: List[ChatMessage]
    max_tokens: Optional[int] = 256
    temperature: Optional[float] = 0.7

# --- Auth Dependency ---
def verify_api_key(x_api_key: Optional[str] = Header(None), authorization: Optional[str] = Header(None)):
    key = x_api_key
    if not key and authorization and authorization.startswith("Bearer "):
        key = authorization.replace("Bearer ", "").strip()

    if not key:
        raise HTTPException(status_code=401, detail="Missing API key (x-api-key or Bearer token)")

    tenant = get_tenant_by_key(key)
    if not tenant:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return tenant

# --- Async LLM Forwarder ---
async def call_llm(prompt: str, model_name: str = OLLAMA_MODEL) -> str:
    try:
        async with httpx.AsyncClient(timeout=45.0) as client:
            res = await client.post(
                OLLAMA_URL,
                json={"model": model_name, "prompt": prompt, "stream": False}
            )
            if res.status_code == 200:
                return res.json().get("response", "").strip()
    except Exception:
        pass
    return f"[Simulated AI Response] Safely processed sanitized prompt: {prompt}"

# --- Dashboard UI Route ---
@app.get("/", include_in_schema=False)
@app.get("/dashboard", include_in_schema=False)
async def serve_dashboard():
    dashboard_path = Path("dashboard.html")
    if not dashboard_path.exists():
        raise HTTPException(status_code=404, detail="dashboard.html not found in project root")
    return FileResponse(dashboard_path)

# --- Health Check (Kubernetes / Docker Ready) ---
@app.get("/healthz")
async def health_check():
    return {"status": "ok", "service": "ai-guardrail-firewall", "version": "3.0.0"}

# --- Core Secure Processing Pipeline ---
async def process_secure_prompt(user_prompt: str, tenant: dict, model_name: str = OLLAMA_MODEL):
    start_time = time.perf_counter()
    tenant_id = tenant["tenant_id"]
    threshold = tenant.get("injection_threshold", 0.65)

    # 1. Distributed Rate Limiting (Redis with local OS Semaphore fallback)
    if not rate_limiter.acquire(tenant_id):
        latency_ms = (time.perf_counter() - start_time) * 1000
        log_request(tenant_id, user_prompt[:120], False, 0.0, "RATE_LIMITED", latency_ms)
        raise HTTPException(status_code=429, detail="Rate limit exceeded (Redis / OS Semaphore)")

    try:
        # 2. Input PII Reversible Tokenization
        tokenized_prompt, vault = pii_scanner.tokenize(user_prompt)
        pii_detected = len(vault) > 0

        # 3. Input Prompt Injection Scan (Tier-1 RF / Tier-2 DeBERTa)
        risk_score, tier_used = injection_scanner.scan(tokenized_prompt)
        if risk_score >= threshold:
            latency_ms = (time.perf_counter() - start_time) * 1000
            log_request(tenant_id, tokenized_prompt, pii_detected, risk_score, "BLOCKED_INJECTION", latency_ms)
            send_security_alert(
                tenant_id,
                "BLOCKED_INJECTION",
                risk_score,
                f"Detected by {tier_used}. Prompt: {tokenized_prompt[:80]}"
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "Prompt injection blocked",
                    "risk_score": risk_score,
                    "detector": tier_used
                }
            )

        # 4. Async Forward to LLM (Only sees tokenized prompt, never raw PII)
        raw_reply = await call_llm(tokenized_prompt, model_name)

        # 5. Output Guardrail Scan (Prevents leaks/secrets in LLM reply)
        is_safe, out_reason = output_scanner.scan(raw_reply)
        if not is_safe:
            latency_ms = (time.perf_counter() - start_time) * 1000
            log_request(tenant_id, tokenized_prompt, pii_detected, risk_score, "BLOCKED_OUTPUT", latency_ms)
            send_security_alert(tenant_id, "BLOCKED_OUTPUT", risk_score, out_reason)
            raise HTTPException(status_code=403, detail={"error": out_reason})

        # 6. Reversible Detokenization (Restore original PII for authorized caller)
        final_reply = pii_scanner.detokenize(raw_reply, vault)

        latency_ms = (time.perf_counter() - start_time) * 1000
        log_request(tenant_id, tokenized_prompt, pii_detected, risk_score, "ALLOWED", latency_ms)

        return {
            "status": "ALLOWED",
            "tenant_id": tenant_id,
            "pii_detected": pii_detected,
            "sanitized_prompt": tokenized_prompt,
            "risk_score": risk_score,
            "detector": tier_used,
            "response": final_reply,
            "latency_ms": round(latency_ms, 2)
        }
    finally:
        rate_limiter.release(tenant_id)

# --- Legacy Dashboard Endpoint ---
@app.post("/v1/secure-chat")
async def secure_chat(req: PromptRequest, tenant: dict = Depends(verify_api_key)):
    return await process_secure_prompt(req.prompt, tenant)

# --- OpenAI-Compatible Drop-In Endpoint ---
@app.post("/v1/chat/completions")
async def openai_chat_completions(req: OpenAIChatRequest, tenant: dict = Depends(verify_api_key)):
    user_messages = [m.content for m in req.messages if m.role == "user"]
    prompt_to_scan = user_messages[-1] if user_messages else ""

    result = await process_secure_prompt(prompt_to_scan, tenant, model_name=req.model or OLLAMA_MODEL)

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": req.model or OLLAMA_MODEL,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": result["response"]},
                "finish_reason": "stop"
            }
        ],
        "firewall_metadata": {
            "pii_redacted": result["pii_detected"],
            "risk_score": result["risk_score"],
            "detector": result["detector"],
            "latency_ms": result["latency_ms"]
        }
    }

# --- Compliance Audit Export (DPDP / GDPR CSV) ---
@app.get("/v1/audit/export")
async def export_audit_logs(tenant: dict = Depends(verify_api_key)):
    tenant_id = tenant["tenant_id"]
    db = SessionLocal()
    try:
        rows = (
            db.query(AuditLog)
            .filter(AuditLog.tenant_id == tenant_id)
            .order_by(AuditLog.log_id.desc())
            .all()
        )
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["log_id", "timestamp", "tenant_id", "masked_prompt", "pii_detected", "risk_score", "action_taken", "latency_ms"])
        for r in rows:
            writer.writerow([r.log_id, r.timestamp, r.tenant_id, r.masked_prompt, r.pii_detected, r.risk_score, r.action_taken, r.latency_ms])
        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=audit_logs_{tenant_id}.csv"}
        )
    finally:
        db.close()