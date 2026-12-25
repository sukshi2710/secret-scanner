# Secret Scanner

A Python-based cybersecurity tool for detecting hardcoded secrets, API keys, tokens, and sensitive credentials across local filesystems and Git commit history. It combines regex-based rule matching with Shannon entropy analysis and automated pre-commit hooks to help developers prevent credential leaks.

## Features

- **Dual Detection Engine:** Combines customizable regex rules (`rules.py`) with Shannon entropy calculation (`entropy.py`) to detect both known secret formats and high-entropy unknown strings.
- **Git History Scanning:** Audits past commits (`githistory.py`) to catch secrets that were previously committed and later removed.
- **False-Positive Reduction:** Includes a validation module (`validator.py`) to verify and filter detected candidates.
- **Pre-Commit Hook Integration:** Automatically installs a Git pre-commit hook (`install_hook.py`) to block secrets before they enter your repository.
- **Multiple Interfaces:** Run scans via the Command Line Interface (`cli.py`) or the interactive application (`app.py`).
- **Structured Reporting:** Generates clear scan summaries via the reporting module (`reporting.py`).
- **Performance Benchmarking:** Includes a built-in script (`benchmark.py`) to test scanning speed and accuracy.

## Project Structure

```text
secret-scanner/
├── app.py                  # Main application interface
├── cli.py                  # Command-line interface for terminal/CI usage
├── install_hook.py         # Script to install the Git pre-commit hook
├── benchmark.py            # Performance benchmarking script
├── requirements.txt        # Python dependencies
├── sample_test/            # Sample files for testing (.env, config.py)
└── scanner/
    ├── __init__.py
    ├── engine.py           # Core scanning orchestration engine
    ├── entropy.py          # Shannon entropy analysis module
    ├── githistory.py       # Git commit history scanner
    ├── reporting.py        # Output formatting and report generation
    ├── rules.py            # Regex detection rules and patterns
    └── validator.py        # Finding validation and filtering
```

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/<your-username>/secret-scanner.git
   cd secret-scanner
   ```

2. **Create and activate a virtual environment (recommended):**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### 1. Run via CLI
Scan a directory or file (e.g., the included `sample_test/` folder):
```bash
python cli.py sample_test/
```

### 2. Run the Application
Launch the main application interface:
```bash
python app.py
```

### 3. Install the Git Pre-Commit Hook
Protect your local repository from accidental secret commits:
```bash
python install_hook.py
```

### 4. Run Benchmarks
Measure the scanner's execution performance:
```bash
python benchmark.py
```

## Disclaimer

This tool is intended for authorized security auditing, educational purposes, and defensive software development. Always ensure you have permission before scanning repositories or directories you do not own.

## License

This project is licensed under the MIT License.
