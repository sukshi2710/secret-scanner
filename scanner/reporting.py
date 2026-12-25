import os
import datetime
from fpdf import FPDF

# Dynamic Incident Response Playbook details
PLAYBOOK_DATA = {
    "AWS Access Key ID": {
        "portal_name": "AWS IAM Management Console",
        "revoke_url": "https://console.aws.amazon.com/iam/home#/users",
        "env_var": "AWS_ACCESS_KEY_ID",
        "compliance": "CIS AWS Benchmark v1.4, PCI-DSS Req 8.2"
    },
    "AWS Secret Access Key": {
        "portal_name": "AWS IAM Management Console",
        "revoke_url": "https://console.aws.amazon.com/iam/home#/security_credentials",
        "env_var": "AWS_SECRET_ACCESS_KEY",
        "compliance": "CIS AWS Benchmark v1.4, PCI-DSS Req 8.2"
    },
    "GitHub Personal Access Token": {
        "portal_name": "GitHub Developer Settings",
        "revoke_url": "https://github.com/settings/tokens",
        "env_var": "GITHUB_TOKEN",
        "compliance": "OWASP Top 10 A02:2021, SOC2 CC6.1"
    },
    "Stripe Live API Key": {
        "portal_name": "Stripe API Keys Dashboard",
        "revoke_url": "https://dashboard.stripe.com/apikeys",
        "env_var": "STRIPE_SECRET_KEY",
        "compliance": "PCI-DSS Level 1 Req 3.4, OWASP A07"
    },
    "Database Connection String": {
        "portal_name": "Database Admin Console / Cloud Provider",
        "revoke_url": "https://aws.amazon.com/rds/ or localhost",
        "env_var": "DATABASE_URL",
        "compliance": "GDPR Art. 32, PCI-DSS Req 8.2.1"
    },
    "JSON Web Token (JWT)": {
        "portal_name": "Auth Provider / Identity Service",
        "revoke_url": "https://auth0.com/ or local identity server",
        "env_var": "AUTH_BEARER_TOKEN",
        "compliance": "RFC 7519, OWASP API Security Top 10 API2"
    }
}

DEFAULT_PLAYBOOK = {
    "portal_name": "Credential Issuer Security Portal",
    "revoke_url": "https://example.com/security",
    "env_var": "APP_SECRET_KEY",
    "compliance": "OWASP Top 10: Cryptographic Failures"
}

def get_playbook(secret_type: str, file_path: str, line_no: int, commit_hash: str = None):
    clean_type = secret_type.replace("[Git History] ", "")
    meta = PLAYBOOK_DATA.get(clean_type, DEFAULT_PLAYBOOK)
    
    git_clean_cmd = f"git filter-repo --invert-paths --path {file_path}"
    if commit_hash and commit_hash != "Local":
        git_clean_cmd += f" (Introduced in Commit: {commit_hash})"

    return {
        "portal_name": meta["portal_name"],
        "revoke_url": meta["revoke_url"],
        "env_var": meta["env_var"],
        "compliance": meta["compliance"],
        "git_cmd": git_clean_cmd,
        "python_snippet": f"import os\nsecret = os.getenv('{meta['env_var']}')",
        "node_snippet": f"const secret = process.env.{meta['env_var']};"
    }

class SecurityReportPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(33, 37, 41)
        self.cell(0, 10, "CONFIDENTIAL: Security Audit & Credential Leak Report", ln=True, align="L")
        self.set_draw_color(200, 200, 200)
        self.line(10, 22, 200, 22)
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}} | Sensitive Data Exposure Scanner", align="C")

def compute_security_posture(findings):
    critical_count = sum(1 for f in findings if f.get("severity") == "Critical")
    high_count = sum(1 for f in findings if f.get("severity") == "High")
    
    if critical_count > 0:
        return "F (Compromised - Critical Action Required)", (220, 53, 69)
    elif high_count > 2:
        return "D (At Risk - High-Severity Secrets Exposed)", (253, 126, 20)
    elif high_count > 0:
        return "C (Needs Attention - Credentials Found)", (255, 193, 7)
    elif len(findings) > 0:
        return "B (Low Risk - Review Advised)", (23, 162, 184)
    return "A+ (Compliant - No Leaks Detected)", (40, 167, 69)

def generate_pdf_report(findings, scanned_count, scan_target):
    pdf = SecurityReportPDF()
    pdf.alias_nb_pages()
    pdf.add_page()
    
    # Title & Metadata
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(24, 43, 73)
    pdf.cell(0, 10, "Executive Security Assessment Report", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 100, 100)
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    grade, grade_color = compute_security_posture(findings)

    pdf.cell(0, 6, f"Assessment Date: {timestamp} | Target: {scan_target}", ln=True)
    pdf.cell(0, 6, f"Files Scanned: {scanned_count} | Total Identified Exposures: {len(findings)}", ln=True)
    pdf.ln(4)

    # Posture Badge
    pdf.set_fill_color(*grade_color)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, f"  Overall Security Posture: {grade}", ln=True, fill=True)
    pdf.ln(6)

    # Findings Table Header
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_fill_color(240, 240, 240)
    pdf.cell(20, 8, "Severity", 1, 0, "C", fill=True)
    pdf.cell(50, 8, "Exposure Type", 1, 0, "L", fill=True)
    pdf.cell(65, 8, "File & Location", 1, 0, "L", fill=True)
    pdf.cell(55, 8, "Masked Value", 1, 1, "L", fill=True)

    pdf.set_font("Helvetica", "", 9)
    if not findings:
        pdf.cell(190, 8, "No credential leaks identified in this assessment.", 1, 1, "C")
    else:
        for f in findings:
            sev = f.get("severity", "Medium")
            # Set severity color
            if sev == "Critical":
                pdf.set_text_color(220, 53, 69)
            elif sev == "High":
                pdf.set_text_color(253, 126, 20)
            else:
                pdf.set_text_color(40, 167, 69)

            pdf.cell(20, 7, sev, 1, 0, "C")
            pdf.set_text_color(0, 0, 0)
            
            clean_type = f.get("type", "Secret")[:24]
            loc_str = f"{f.get('file', 'N/A')}:{f.get('line', '0')}"[-35:]
            token_str = f.get("masked_token", "")[:28]

            pdf.cell(50, 7, clean_type, 1, 0, "L")
            pdf.cell(65, 7, loc_str, 1, 0, "L")
            pdf.cell(55, 7, token_str, 1, 1, "L")

    # Compliance Impact Section
    pdf.ln(8)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Regulatory & Compliance Impact Assessment", ln=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5, (
        "- OWASP Top 10 (A02:2021 - Cryptographic Failures): Hardcoded credentials in source code violate secure deployment guidelines.\n"
        "- PCI-DSS v4.0 Requirement 8.2: User authentication credentials must be secured and not stored in plaintext scripts.\n"
        "- GDPR Article 32: Technical and organizational measures must ensure system security; credentials in repositories allow privilege escalation."
    ))

    # Incident Response Playbook Summary
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Prescribed Incident Response Steps", ln=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5, (
        "1. Credential Revocation: Invalidate all listed keys immediately in their respective cloud consoles.\n"
        "2. Git History Sanitization: Run `git filter-repo` to scrub historical pack objects, as deleting code does not purge commit trees.\n"
        "3. Environment Variable Injection: Inject all configurations via dynamic runtime environments or Secret Managers."
    ))

    return bytes(pdf.output())