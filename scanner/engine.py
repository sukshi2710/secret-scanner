import os
from pathlib import Path
from scanner.rules import PATTERNS, CONTEXT_KEYWORDS, REMEDIATION_MAP
from scanner.entropy import calculate_shannon_entropy, is_high_entropy
from scanner.validator import analyze_token_passive

IGNORED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__",
    ".idea", ".vscode", "dist", "build", "scanner"
}
ALLOWED_EXTS = {".py", ".env", ".json", ".yaml", ".yml", ".txt", ".js", ".ts", ".html", ".conf", ".ini", ".cfg", ".sql"}

def mask_token(token: str) -> str:
    """Mask the secret while keeping initial and trailing characters visible."""
    if len(token) <= 6:
        return "*" * len(token)
    keep_prefix = min(4, len(token) // 4)
    keep_suffix = min(3, len(token) // 4)
    masked_part = "*" * (len(token) - keep_prefix - keep_suffix)
    return f"{token[:keep_prefix]}{masked_part}{token[-keep_suffix:]}"

def scan_line(line: str, line_no: int, file_path: str):
    findings = []
    
    # 1. Deterministic Regex Matching
    for pattern in PATTERNS:
        matches = pattern["regex"].finditer(line)
        for match in matches:
            secret_value = match.group(0)
            
            # Passive validation & Canary detection
            is_canary, status_note, adj_severity = analyze_token_passive(pattern["type"], secret_value)
            final_severity = adj_severity if adj_severity else pattern["severity"]

            findings.append({
                "file": file_path,
                "line": line_no,
                "type": pattern["type"],
                "severity": final_severity,
                "masked_token": mask_token(secret_value),
                "entropy": calculate_shannon_entropy(secret_value),
                "is_canary": is_canary,
                "token_status": status_note,
                "remediation": REMEDIATION_MAP.get(final_severity, pattern["description"])
            })
            
    # 2. Shannon Entropy / Generic Unstructured Detection
    if any(k in line.lower() for k in CONTEXT_KEYWORDS) and "=" in line:
        stripped = line.strip()
        if stripped.startswith("#") or "re.compile" in line or '"regex":' in line:
            return findings

        parts = line.split("=", 1)
        if len(parts) == 2:
            candidate = parts[1].strip().strip("'\"").strip(";").strip()
            if " " not in candidate and "\\" not in candidate and len(candidate) >= 16:
                if is_high_entropy(candidate, threshold=3.8):
                    if not any(f["line"] == line_no for f in findings):
                        is_canary, status_note, adj_severity = analyze_token_passive("Generic", candidate)
                        final_sev = adj_severity if adj_severity else "High"
                        
                        findings.append({
                            "file": file_path,
                            "line": line_no,
                            "type": "High-Entropy Generic Secret",
                            "severity": final_sev,
                            "masked_token": mask_token(candidate),
                            "entropy": calculate_shannon_entropy(candidate),
                            "is_canary": is_canary,
                            "token_status": status_note,
                            "remediation": REMEDIATION_MAP.get(final_sev, "Rotate and isolate credentials.")
                        })
                        
    return findings

def scan_directory(target_path: str):
    all_findings = []
    files_scanned = 0
    p = Path(target_path)
    
    # Direct File Scan
    if p.is_file():
        if p.suffix.lower() in ALLOWED_EXTS or p.name.startswith(".env"):
            files_scanned = 1
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line_idx, line in enumerate(f, start=1):
                        all_findings.extend(scan_line(line, line_idx, str(p)))
            except Exception:
                pass
        return files_scanned, all_findings

    # Directory Walk
    for root, dirs, files in os.walk(target_path):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        
        for file in files:
            file_path = Path(root) / file
            if file_path.suffix.lower() in ALLOWED_EXTS or file_path.name.startswith(".env"):
                files_scanned += 1
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_idx, line in enumerate(f, start=1):
                            all_findings.extend(scan_line(line, line_idx, str(file_path)))
                except Exception:
                    continue
                    
    return files_scanned, all_findings