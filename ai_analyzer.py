"""
ai_analyzer.py - AI-Powered Vulnerability Analysis using Groq (Free API)
"""

import os
import json
import httpx
from dotenv import load_dotenv

load_dotenv()

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL   = "llama-3.3-70b-versatile"   # free, fast, powerful


def get_groq_key():
    key = os.getenv("GROQ_API_KEY", "").strip()
    if not key or key == "your_groq_api_key_here":
        raise ValueError(
            "GROQ_API_KEY not set. Add it to your .env file as: GROQ_API_KEY=gsk_..."
        )
    return key


def _groq_chat(messages: list, max_tokens: int = 3000) -> str:
    """Send messages to Groq and return the reply text."""
    headers = {
        "Authorization": f"Bearer {get_groq_key()}",
        "Content-Type":  "application/json",
    }
    payload = {
        "model":      GROQ_MODEL,
        "max_tokens": max_tokens,
        "messages":   messages,
        "temperature": 0.3,
    }
    resp = httpx.post(GROQ_API_URL, headers=headers, json=payload, timeout=60)
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"].strip()


def analyze_vulnerabilities(scan_results: dict) -> dict:
    """Send scan results to Groq/Llama for AI-powered vulnerability analysis."""

    target     = scan_results.get("target", "Unknown target")
    nmap_data  = scan_results.get("nmap_results", {})
    http_data  = scan_results.get("http_results", {})
    summary    = "\n".join(scan_results.get("summary", []))

    prompt = f"""You are a cybersecurity expert. Analyze the following vulnerability scan results for: {target}

=== NMAP RESULTS ===
Host: {nmap_data.get('host','N/A')}
OS Guess: {nmap_data.get('os_guess','Unknown')}
Open Ports: {json.dumps(nmap_data.get('open_ports', []), indent=2)}

=== HTTP SECURITY SCAN ===
URL: {http_data.get('url','N/A')}
Status Code: {http_data.get('status_code','N/A')}
Server Header: {http_data.get('server','Not exposed')}
SSL Enabled: {http_data.get('ssl_enabled', False)}
Missing Security Headers: {', '.join(http_data.get('missing_headers', [])) or 'None'}
Interesting Findings: {json.dumps(http_data.get('interesting_findings', []))}
Cookie Issues: {json.dumps(http_data.get('cookies', []))}

=== SUMMARY ===
{summary}

Respond ONLY with a valid JSON object — no markdown, no explanation, no code fences. Use this exact structure:
{{
  "overall_risk_level": "Critical|High|Medium|Low|Info",
  "overall_risk_score": <0-10>,
  "executive_summary": "<2-3 sentence plain English summary>",
  "vulnerabilities": [
    {{
      "id": "VULN-001",
      "title": "<name>",
      "severity": "Critical|High|Medium|Low|Info",
      "severity_score": <0-10>,
      "affected_component": "<port/header/service>",
      "description": "<plain English explanation>",
      "how_attackers_exploit": "<how an attacker would abuse this>",
      "real_world_impact": "<what damage could happen>",
      "remediation": "<step-by-step fix>",
      "references": ["<CVE or link if applicable>"]
    }}
  ],
  "positive_findings": ["<good security practices found>"],
  "priority_action_plan": [
    {{
      "priority": 1,
      "action": "<what to do first>",
      "reason": "<why urgent>"
    }}
  ],
  "compliance_notes": "<PCI-DSS/OWASP notes>"
}}"""

    try:
        raw = _groq_chat([{"role": "user", "content": prompt}], max_tokens=3000)

        # Strip any accidental markdown fences
        clean = raw
        if "```" in clean:
            parts = clean.split("```")
            # take the part that looks like JSON
            for part in parts:
                part = part.strip()
                if part.startswith("{"):
                    clean = part
                    break
            else:
                clean = parts[1] if len(parts) > 1 else clean
            if clean.startswith("json"):
                clean = clean[4:].strip()

        analysis = json.loads(clean)
        return {"success": True, "analysis": analysis}

    except json.JSONDecodeError as e:
        # Return a safe fallback so the UI still shows something
        return {
            "success": False,
            "error": f"AI returned invalid JSON: {e}",
            "analysis": _fallback_analysis(scan_results)
        }
    except httpx.HTTPStatusError as e:
        return {"success": False, "error": f"Groq API error {e.response.status_code}: {e.response.text}", "analysis": _fallback_analysis(scan_results)}
    except ValueError as e:
        return {"success": False, "error": str(e), "analysis": _fallback_analysis(scan_results)}
    except Exception as e:
        return {"success": False, "error": f"Analysis failed: {e}", "analysis": _fallback_analysis(scan_results)}


def _fallback_analysis(scan_results: dict) -> dict:
    """Basic rule-based analysis when AI fails — so UI always shows results."""
    nmap  = scan_results.get("nmap_results", {})
    http  = scan_results.get("http_results", {})
    ports = nmap.get("open_ports", [])
    miss  = http.get("missing_headers", [])

    vulns = []
    score = 0

    for p in ports:
        sev = "High" if p["port"] in [21,23,3389,5900] else "Medium"
        score = max(score, 7 if sev=="High" else 5)
        vulns.append({
            "id":   f"VULN-{len(vulns)+1:03d}",
            "title": f"Open port {p['port']} ({p.get('service','unknown')})",
            "severity": sev, "severity_score": 7 if sev=="High" else 5,
            "affected_component": f"Port {p['port']}/{p.get('protocol','tcp')}",
            "description": f"Port {p['port']} is open and running {p.get('service','unknown')}.",
            "how_attackers_exploit": "Attackers can probe this service for known vulnerabilities.",
            "real_world_impact": "May allow unauthorized access if service is misconfigured.",
            "remediation": "Close unused ports. Keep services updated. Use a firewall.",
            "references": []
        })

    for h in miss:
        score = max(score, 4)
        vulns.append({
            "id":   f"VULN-{len(vulns)+1:03d}",
            "title": f"Missing header: {h}",
            "severity": "Medium", "severity_score": 4,
            "affected_component": "HTTP Headers",
            "description": f"The {h} security header is not set.",
            "how_attackers_exploit": "Missing headers can enable XSS, clickjacking, and MIME attacks.",
            "real_world_impact": "Users' browsers lack protection against common web attacks.",
            "remediation": f"Add the {h} header to your web server configuration.",
            "references": ["https://owasp.org/www-project-secure-headers/"]
        })

    level = "High" if score>=7 else "Medium" if score>=4 else "Low" if score>0 else "Info"
    return {
        "overall_risk_level":  level,
        "overall_risk_score":  score,
        "executive_summary":   f"Scan found {len(ports)} open port(s) and {len(miss)} missing security header(s). (AI analysis unavailable — showing rule-based results.)",
        "vulnerabilities":     vulns,
        "positive_findings":   [],
        "priority_action_plan": [{"priority":1,"action":"Review all open ports","reason":"Reduce attack surface"}],
        "compliance_notes":    ""
    }


def chat_with_ai(message: str, context: str = "") -> str:
    """Chat endpoint for the UI chat tab."""
    system = (
        "You are a cybersecurity expert assistant. "
        "Help developers understand vulnerabilities and how to fix them. "
        "STRICT FORMATTING RULES: "
        "Never use asterisks (*) or markdown symbols like **, *, ##, __. "
        "Use plain numbered lists like 1. 2. 3. for steps. "
        "Use plain dashes like - for bullet points. "
        "Write section headers as plain text ending with a colon. "
        "Keep responses structured, clear, and in plain readable text only."
    )
    user_msg = message
    if context:
        user_msg = f"Context from a recent vulnerability scan:\n{context}\n\nUser question: {message}"

    try:
        return _groq_chat([
            {"role": "system", "content": system},
            {"role": "user",   "content": user_msg},
        ], max_tokens=1000)
    except httpx.HTTPStatusError as e:
        return f"Groq API error {e.response.status_code}: {e.response.text}"
    except Exception as e:
        return f"Error getting AI response: {e}"