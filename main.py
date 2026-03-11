"""
main.py - FastAPI Backend Server
Main entry point for the AI Vulnerability Scanner API
"""

import os
import json
import uuid
from datetime import datetime
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from dotenv import load_dotenv

from scanner import run_full_scan
from ai_analyzer import analyze_vulnerabilities, chat_with_ai
from report_generator import generate_pdf_report, generate_json_report

load_dotenv()

app = FastAPI(
    title="AI Vulnerability Scanner",
    description="Intelligent cybersecurity analysis using LLM",
    version="1.0.0"
)

# Allow frontend to communicate with backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory store for scan results (use a DB in production)
scan_store = {}

# ─── Request/Response Models ──────────────────────────────────────────────────

class ScanRequest(BaseModel):
    target: str  # URL, IP, or domain

class ChatRequest(BaseModel):
    message: str
    scan_id: str = ""  # Optional: provide context from a scan

class ReportRequest(BaseModel):
    scan_id: str
    format: str = "pdf"  # "pdf" or "json"


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    """Serve the main frontend HTML file."""
    frontend_path = os.path.join(os.path.dirname(__file__), "frontend", "index.html")
    if os.path.exists(frontend_path):
        with open(frontend_path, "r") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h1>Frontend not found. Place index.html in the frontend/ folder.</h1>")


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    api_key = os.getenv("ANTHROPIC_API_KEY", "")
    return {
        "status": "running",
        "api_key_configured": bool(api_key and api_key != "your_anthropic_api_key_here"),
        "timestamp": datetime.now().isoformat()
    }


@app.post("/scan")
async def start_scan(request: ScanRequest):
    """
    Start a vulnerability scan on the given target.
    Runs scan then AI analysis.
    """
    target = request.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target cannot be empty")

    scan_id = str(uuid.uuid4())

    try:
        # Step 1: Run security scans
        print(f"[*] Scan started for: {target} (ID: {scan_id})")
        scan_results = run_full_scan(target)

        # Step 2: AI analysis
        print(f"[*] Running AI analysis...")
        ai_results = analyze_vulnerabilities(scan_results)

        # Step 3: Store results
        scan_store[scan_id] = {
            "scan_id": scan_id,
            "target": target,
            "timestamp": datetime.now().isoformat(),
            "scan_results": scan_results,
            "ai_analysis": ai_results
        }

        return {
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "scan_results": scan_results,
            "ai_analysis": ai_results
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")


@app.get("/scan/{scan_id}")
async def get_scan_result(scan_id: str):
    """Retrieve stored scan results by ID."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_store[scan_id]


@app.get("/scans")
async def list_scans():
    """List all scans (most recent first)."""
    scans = []
    for scan_id, data in scan_store.items():
        analysis = data.get("ai_analysis", {}).get("analysis", {})
        scans.append({
            "scan_id": scan_id,
            "target": data.get("target"),
            "timestamp": data.get("timestamp"),
            "risk_level": analysis.get("overall_risk_level", "Unknown"),
            "risk_score": analysis.get("overall_risk_score", 0),
            "vuln_count": len(analysis.get("vulnerabilities", []))
        })
    return sorted(scans, key=lambda x: x["timestamp"], reverse=True)


@app.post("/chat")
async def chat(request: ChatRequest):
    """
    Chat with the AI about security topics or scan results.
    """
    context = ""
    if request.scan_id and request.scan_id in scan_store:
        stored = scan_store[request.scan_id]
        analysis = stored.get("ai_analysis", {}).get("analysis", {})
        context = f"Target: {stored.get('target')}\n"
        context += f"Risk Level: {analysis.get('overall_risk_level')}\n"
        context += f"Summary: {analysis.get('executive_summary')}\n"
        vulns = analysis.get("vulnerabilities", [])
        context += f"Vulnerabilities found: {[v['title'] for v in vulns]}"

    response = chat_with_ai(request.message, context)
    return {"response": response}


@app.post("/report")
async def generate_report(request: ReportRequest):
    """
    Generate a PDF or JSON report for a completed scan.
    """
    scan_id = request.scan_id
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")

    stored = scan_store[scan_id]
    scan_results = stored["scan_results"]
    ai_analysis = stored["ai_analysis"]

    os.makedirs("reports", exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target_safe = stored["target"].replace("://", "_").replace("/", "_").replace(".", "_")

    if request.format == "json":
        output_path = f"reports/scan_{target_safe}_{timestamp}.json"
        generate_json_report(scan_results, ai_analysis, output_path)
        return FileResponse(
            path=output_path,
            filename=os.path.basename(output_path),
            media_type="application/json"
        )
    else:
        output_path = f"reports/scan_{target_safe}_{timestamp}.pdf"
        generate_pdf_report(scan_results, ai_analysis, output_path)
        return FileResponse(
            path=output_path,
            filename=os.path.basename(output_path),
            media_type="application/pdf"
        )


# ─── Run Server ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", 8000))
    print(f"\n🔐 AI Vulnerability Scanner starting...")
    print(f"   Open browser at: http://localhost:{port}")
    print(f"   API docs at:     http://localhost:{port}/docs\n")
    uvicorn.run("main:app", host=host, port=port, reload=True)
