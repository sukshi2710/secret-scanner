import os
import tempfile
from pathlib import Path
from scanner.engine import scan_directory

# Synthetic ground-truth dataset: (code_snippet, should_detect)
BENCHMARK_CASES = [
    # True Positives (Secrets that must be caught)
    ("AWS_KEY=dummy_fixture_for_benchmark", True, "AWS Key"),
    ("gh_token = 'dummy_fixture_for_benchmark'", True, "GitHub Token"),
    ("stripe_key = 'dummy_fixture_for_benchmark'", True, "Stripe Key"),
    ("DB_URI = 'dummy_fixture_for_benchmark'", True, "Database URI"),
    ("secret_salt = 'dummy_fixture_for_benchmark'", True, "High Entropy Hash"),
    
    # True Negatives (Normal code that should NOT be flagged)
    ("app_name = 'Sensitive Data Exposure Scanner'", False, "Standard String"),
    ("max_retries = 5", False, "Integer Assignment"),
    ("base_url = 'https://api.github.com/v3/users'", False, "Standard Public URL"),
    ("logger.info('Processing transaction for user_id')", False, "Standard Log"),
    ("color_code = '#FFFFFF'", False, "Hex Color"),
]

def run_benchmark():
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "benchmark_test.py"
        with open(test_file, "w", encoding="utf-8") as f:
            for snippet, _, _ in BENCHMARK_CASES:
                f.write(snippet + "\n")

        _, findings = scan_directory(tmp_dir)
        detected_lines = {f["line"] for f in findings}

        tp = 0  # True Positives
        fp = 0  # False Positives
        tn = 0  # True Negatives
        fn = 0  # False Negatives

        print("=" * 65)
        print(" SENSITIVE DATA EXPOSURE SCANNER - BENCHMARK EVALUATION")
        print("=" * 65)

        for idx, (snippet, is_secret, label) in enumerate(BENCHMARK_CASES, start=1):
            detected = idx in detected_lines
            status = "PASS"
            if is_secret and detected:
                tp += 1
            elif is_secret and not detected:
                fn += 1
                status = "FAIL (False Negative)"
            elif not is_secret and detected:
                fp += 1
                status = "FAIL (False Positive)"
            else:
                tn += 1

            flag = "[x]" if detected else "[ ]"
            print(f"Line {idx:02d}: {flag} Expected: {str(is_secret):<5} | {label:<22} -> {status}")

        total_secrets = tp + fn
        total_clean = tn + fp
        precision = (tp / (tp + fp)) * 100 if (tp + fp) > 0 else 0
        recall = (tp / (tp + fn)) * 100 if (tp + fn) > 0 else 0
        accuracy = ((tp + tn) / len(BENCHMARK_CASES)) * 100

        print("-" * 65)
        print(f"Total Test Cases : {len(BENCHMARK_CASES)}")
        print(f"True Positives   : {tp}/{total_secrets}")
        print(f"False Positives  : {fp}/{total_clean}")
        print(f"Precision        : {precision:.2f}%")
        print(f"Recall           : {recall:.2f}%")
        print(f"Accuracy         : {accuracy:.2f}%")
        print("=" * 65)

if __name__ == "__main__":
    run_benchmark()