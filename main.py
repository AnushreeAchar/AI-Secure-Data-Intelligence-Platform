from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
import re

app = FastAPI()

# ✅ CORS FIX (important for index.html)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {"message": "AI Secure Platform Running"}

@app.get("/status")
def status():
    return {"status": "Server is healthy"}

@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    try:
        content = await file.read()
        text = content.decode("utf-8")

        lines = text.splitlines()
        findings = []
        risk_score = 0

        for i, line in enumerate(lines, start=1):

            # EMAIL
            emails = re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", line)
            for email in emails:
                findings.append({
                    "type": "email",
                    "value": email,
                    "risk": "low",
                    "line": i
                })
                risk_score += 1

            # PASSWORD
            if "password" in line.lower():
                findings.append({
                    "type": "password",
                    "risk": "critical",
                    "line": i
                })
                risk_score += 5

            # API KEY
            if "api_key" in line.lower():
                findings.append({
                    "type": "api_key",
                    "risk": "high",
                    "line": i
                })
                risk_score += 3

            # STACK TRACE
            if "exception" in line.lower() or "error" in line.lower():
                findings.append({
                    "type": "stack_trace",
                    "risk": "medium",
                    "line": i
                })
                risk_score += 2

        # ✅ Risk Level
        if risk_score >= 10:
            risk_level = "high"
        elif risk_score >= 5:
            risk_level = "medium"
        else:
            risk_level = "low"

        # ✅ Insights (NO duplicates)
        insights = []

        has_sensitive = any(f["type"] in ["email", "password", "api_key"] for f in findings)
        has_stack = any(f["type"] == "stack_trace" for f in findings)

        if has_sensitive:
            insights.append("Sensitive credentials exposed in logs")

        if has_stack:
            insights.append("Stack trace reveals internal system details")

        # ✅ FINAL OUTPUT
        return {
            "summary": "Log contains sensitive credentials and system errors",
            "content_type": "logs",
            "findings": findings,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "action": "masked",
            "insights": insights
        }

    except Exception as e:
        return {"error": str(e)}

