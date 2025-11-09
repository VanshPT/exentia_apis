# main.py
from typing import List, Tuple
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from google import genai
import json
import os

# ---------- Pydantic models ----------

class VulnerabilityItem(BaseModel):
    file_location: str
    severity: str
    vulnerability: str
    language: str
    start_line: int | None = None
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None

class ScanInput(BaseModel):
    dependency_errors: List[List[str]]
    vulnerabilities: List[VulnerabilityItem]

class IssueSummary(BaseModel):
    file_location: str
    severity: str
    title: str
    language: str
    start_line: str
    start_column: str
    end_line: str
    end_column: str
    vulnerability_description: str
    fix: str

# ---------- FastAPI app & Gemini client ----------

app = FastAPI(title="Vulnerability Summary API")

# IMPORTANT: set GOOGLE_API_KEY in your environment, don't hardcode secrets.
# Example (Linux/macOS):
#   export GOOGLE_API_KEY="your-key-here"
# Example (Windows PowerShell):
#   $env:GOOGLE_API_KEY="your-key-here"
client = genai.Client(api_key=os.getenv("GOOGLE_API_KEY", "AIzaSyClH7hHiFILjChGJwIB1DTMMl_TwJD0ktA"))

# ---------- Helpers ----------

def parse_gemini_json(model_text: str) -> dict:
    """
    Clean common Gemini formatting (markdown fences, 'json' labels)
    and parse the inner JSON object.
    """
    cleaned = model_text.strip()

    # Remove ``` fences if present
    if "```" in cleaned:
        parts = cleaned.split("```")
        for part in parts:
            if "{" in part and "}" in part:
                cleaned = part.strip()
                break

    # Strip a leading 'json' or 'json:' line if present
    lines = cleaned.splitlines()
    if lines and lines[0].strip().lower() in ("json", "json:"):
        lines = lines[1:]
    cleaned = "\n".join(lines).strip()

    # Extract JSON between first { and last }
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise json.JSONDecodeError("No JSON object found", cleaned, 0)

    json_str = cleaned[start : end + 1]
    return json.loads(json_str)


def gemini_for_dependency(lib1: str, lib2: str) -> Tuple[str, str]:
    """
    Ask Gemini to describe a dependency discrepancy between lib1 and lib2
    and propose a fix (ideally upgrading/downgrading lib2).
    Returns (vulnerability_description, fix).
    """
    prompt = f"""
You are a software dependency and security assistant.

There is a dependency discrepancy between these two libraries:

Library A: "{lib1}"
Library B: "{lib2}"

1. Write a short paragraph (2–4 sentences) called "vulnerability_description"
   explaining in simple terms that there is a version discrepancy or potential
   compatibility/security issue between these two libraries and why that might be risky.

2. Write another short paragraph (2–4 sentences) called "fix"
   that recommends a way to resolve the discrepancy, preferably by upgrading or
   downgrading Library B to a version that is likely compatible and secure with Library A.
   If you are unsure of an exact version, suggest checking the official documentation
   and choosing a recent stable version that matches Library A's compatibility matrix.

Return STRICT JSON with exactly this shape:

{{
  "vulnerability_description": "<paragraph>",
  "fix": "<paragraph>"
}}

Do NOT wrap it in markdown, do NOT add ```json or any code fences.
Do not include any extra text before or after the JSON.
"""

    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
        )
        model_text = response.text.strip()
        data = parse_gemini_json(model_text)
        vuln_desc = data.get("vulnerability_description") or data.get("vulnerability") or ""
        fix = data.get("fix") or ""
        return vuln_desc, fix
    except Exception as e:
        # Fallback: generic text if Gemini fails
        return (
            f"There appears to be a version discrepancy or potential compatibility issue between {lib1} and {lib2}. "
            "Using conflicting or outdated dependency versions can lead to bugs, crashes, or known security vulnerabilities.",
            "Review the compatibility matrix and release notes for both libraries, and choose versions that are known to work together. "
            "Prefer upgrading Library B to a recent stable version that officially supports the version of Library A you are using.",
        )


def gemini_for_vulnerability(item: VulnerabilityItem) -> Tuple[str, str]:
    """
    Ask Gemini to elaborate on a single code vulnerability and suggest a fix.
    Returns (vulnerability_description, fix).
    """
    prompt = f"""
You are a security assistant.

Here is a single vulnerability found in code:

File: {item.file_location}
Language: {item.language}
Severity: {item.severity}
Short description: {item.vulnerability}
Location: start_line={item.start_line}, start_column={item.start_column}, end_line={item.end_line}, end_column={item.end_column}

1. Write a short paragraph (3–5 sentences) called "vulnerability_description" that explains
   why this is dangerous, in simple language a non-expert can understand.

2. Write another paragraph (3–5 sentences) called "fix" that explains how the developer should
   fix or mitigate this specific issue (e.g., safer functions, validation, configuration changes).

Return STRICT JSON with exactly this shape:

{{
  "vulnerability_description": "<paragraph>",
  "fix": "<paragraph>"
}}

Do NOT wrap it in markdown, do NOT add ```json or any code fences.
Do not include any extra text before or after the JSON.
"""

    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
        )
        model_text = response.text.strip()
        data = parse_gemini_json(model_text)
        vuln_desc = data.get("vulnerability_description") or data.get("vulnerability") or ""
        fix = data.get("fix") or ""
        return vuln_desc, fix
    except Exception:
        # Fallback: generic explanation based on original text
        return (
            f"This issue is described as: {item.vulnerability}. "
            "If exploited, it could allow attackers to compromise the application, its data, or the underlying system.",
            "To fix this, follow secure coding best practices for this type of vulnerability, such as validating inputs, "
            "avoiding dangerous functions or patterns, enforcing least privilege, and applying any recommended patches or configuration changes.",
        )

# ---------- FastAPI endpoint ----------

@app.post("/summarize", response_model=List[IssueSummary])
async def summarize_scan(input_data: ScanInput):
    """
    Accepts scan JSON (dependency_errors + vulnerabilities) and returns
    one IssueSummary per dependency error and per vulnerability, each with:

      - file_location
      - severity
      - title
      - language
      - start_line
      - start_column
      - end_line
      - end_column
      - vulnerability_description
      - fix
    """
    results: List[IssueSummary] = []

    # 1) Dependency discrepancies -> one IssueSummary per pair
    for pair in input_data.dependency_errors:
        if len(pair) != 2:
            continue
        lib1, lib2 = pair
        vuln_desc, fix = gemini_for_dependency(lib1, lib2)

        results.append(
            IssueSummary(
                file_location="dependencies",
                severity="medium",  # default severity for dependency discrepancy
                title=f"Dependency discrepancy between {lib1} and {lib2}",
                language="N/A",
                start_line="NA",
                start_column="NA",
                end_line="NA",
                end_column="NA",
                vulnerability_description=vuln_desc,
                fix=fix,
            )
        )

    # 2) Code vulnerabilities -> one IssueSummary per vulnerability
    for item in input_data.vulnerabilities:
        vuln_desc, fix = gemini_for_vulnerability(item)

        start_line = str(item.start_line) if item.start_line is not None else "NA"
        start_col = str(item.start_column) if item.start_column is not None else "NA"
        end_line = str(item.end_line) if item.end_line is not None else "NA"
        end_col = str(item.end_column) if item.end_column is not None else "NA"

        results.append(
            IssueSummary(
                file_location=item.file_location,
                severity=item.severity,
                title=item.vulnerability,  # original short vulnerability text
                language=item.language,
                start_line=start_line,
                start_column=start_col,
                end_line=end_line,
                end_column=end_col,
                vulnerability_description=vuln_desc,
                fix=fix,
            )
        )

    return results


# ---------- Optional: run with `python main.py` ----------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
