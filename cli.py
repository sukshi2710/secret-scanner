import sys
import argparse
from scanner.engine import scan_directory

def main():
    parser = argparse.ArgumentParser(description="Sensitive Data Exposure Scanner CLI")
    parser.add_argument("path", nargs="?", default=".", help="Directory or file path to scan")
    parser.add_argument("--fail-on-leak", action="store_true", help="Exit with code 1 if exposures are detected")
    args = parser.parse_args()

    print(f"\n[*] Scanning target: {args.path} ...")
    scanned_count, findings = scan_directory(args.path)

    print(f"[*] Files scanned: {scanned_count}")
    print(f"[*] Exposures found: {len(findings)}\n")

    if findings:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['type']} -> {f['file']}:{f['line']}")
            print(f"  Masked: {f['masked_token']} (Entropy: {f['entropy']})")
            print(f"  Fix:    {f['remediation']}\n")

        if args.fail_on_leak:
            print("[!] Commit blocked: Hardcoded secrets detected.")
            sys.exit(1)
    else:
        print("[+] No sensitive data exposures detected.")
        sys.exit(0)

if __name__ == "__main__":
    main()