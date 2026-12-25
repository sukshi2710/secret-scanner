import subprocess
import os
from scanner.rules import PATTERNS, CONTEXT_KEYWORDS, REMEDIATION_MAP
from scanner.entropy import calculate_shannon_entropy, is_high_entropy
from scanner.validator import analyze_token_passive
from scanner.engine import mask_token

def scan_git_history(repo_path: str):
    """
    Scans the entire git commit history (git log -p) for historical secret leaks,
    even if the files were modified or deleted in the latest commit.
    """
    findings = []
    
    # Verify if target path is a valid git repository
    git_folder = os.path.join(repo_path, ".git")
    if not os.path.exists(repo_path) or (not os.path.exists(git_folder) and repo_path != "."):
        return [{"error": "Target path is not a valid Git repository."}]

    try:
        # Run git log with patches, unified diff format
        cmd = ["git", "-C", repo_path, "log", "-p", "--unified=0"]
        result = subprocess.run(cmd, capture_output=True, text=True, errors="ignore")
        
        if result.returncode != 0:
            return [{"error": "Failed to execute git log command. Ensure git is installed and initialized."}]

        current_commit = "Unknown Commit"
        current_author = "Unknown Author"
        current_file = "Historical File"
        line_no = 0

        for line in result.stdout.splitlines():
            # Parse commit metadata headers
            if line.startswith("commit "):
                current_commit = line.split(" ")[1][:8]
            elif line.startswith("Author: "):
                current_author = line.replace("Author: ", "").strip()
            elif line.startswith("+++ b/"):
                current_file = line.replace("+++ b/", "").strip()
                line_no = 0
            elif line.startswith("@@"):
                # Extract line number offset from unified diff header (e.g., @@ -1,3 +4,5 @@)
                try:
                    parts = line.split(" ")
                    new_file_range = [p for p in parts if p.startswith("+")][0]
                    line_no = int(new_file_range.split(",")[0].replace("+", "")) - 1
                except Exception:
                    line_no = 0
            elif line.startswith("+") and not line.startswith("+++"):
                line_no += 1
                added_content = line[1:].strip()
                
                # 1. Deterministic Regex Matching on historical added lines
                for pattern in PATTERNS:
                    matches = pattern["regex"].finditer(added_content)
                    for match in matches:
                        secret_value = match.group(0)
                        is_canary, status_note, adj_severity = analyze_token_passive(pattern["type"], secret_value)
                        final_severity = adj_severity if adj_severity else pattern["severity"]

                        findings.append({
                            "commit": current_commit,
                            "author": current_author,
                            "file": current_file,
                            "line": line_no,
                            "type": f"[Git History] {pattern['type']}",
                            "severity": final_severity,
                            "masked_token": mask_token(secret_value),
                            "entropy": calculate_shannon_entropy(secret_value),
                            "is_canary": is_canary,
                            "token_status": status_note,
                            "remediation": f"Secret exists in historical commit {current_commit}. Requires git filter-branch or BFG Repo-Cleaner to purge from history."
                        })

                # 2. Shannon Entropy / Generic Unstructured Detection on historical lines
                if any(k in added_content.lower() for k in CONTEXT_KEYWORDS) and "=" in added_content:
                    if not added_content.startswith("#") and "re.compile" not in added_content:
                        parts = added_content.split("=", 1)
                        if len(parts) == 2:
                            candidate = parts[1].strip().strip("'\"").strip(";").strip()
                            if " " not in candidate and "\\" not in candidate and len(candidate) >= 16:
                                if is_high_entropy(candidate, threshold=3.8):
                                    is_canary, status_note, adj_severity = analyze_token_passive("Generic", candidate)
                                    final_sev = adj_severity if adj_severity else "High"
                                    
                                    findings.append({
                                        "commit": current_commit,
                                        "author": current_author,
                                        "file": current_file,
                                        "line": line_no,
                                        "type": "[Git History] High-Entropy Generic Secret",
                                        "severity": final_sev,
                                        "masked_token": mask_token(candidate),
                                        "entropy": calculate_shannon_entropy(candidate),
                                        "is_canary": is_canary,
                                        "token_status": status_note,
                                        "remediation": f"Historical secret found in commit {current_commit}. Purge from git log history."
                                    })
    except Exception as e:
        return [{"error": str(e)}]

    # Deduplicate findings based on commit hash and masked token
    seen = set()
    unique_findings = []
    for f in findings:
        identifier = (f.get("commit"), f.get("file"), f.get("masked_token"))
        if identifier not in seen:
            seen.add(identifier)
            unique_findings.append(f)

    return unique_findings