# Legal Lab Credential Testing Tool

This project is for **authorized local lab testing only**.

It includes:
- `demo_flask_target.py` - an intentionally weak local login app
- `bruteforce_tester.py` - a credential testing script with safety checks
- `lab_wordlist.txt` - sample password list for your local demo

## Safety

- Use only on systems you own or have explicit written permission to test.
- The tester is restricted to `localhost` / loopback targets.

## Quick Start (Windows PowerShell)

1) Open terminal in this folder:

```powershell
cd "c:\Users\yashb\projects\Brute Force Testing Tool\bruteforce-testing-tool"
```

2) Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

3) Install dependencies:

```powershell
pip install -r requirements.txt
pip install flask
```

4) Start the local demo app:

```powershell
python demo_flask_target.py
```

5) In a second terminal, run the tester:

```powershell
python bruteforce_tester.py "http://127.0.0.1:5000/login" --username admin --wordlist lab_wordlist.txt --user-field username --pass-field password --success-status 200 --failure-contains "Login failed" --stop-on-success
```

If successful, the demo app password in this repo should be recovered.

## Resume-Friendly Add-ons

- Export JSON/CSV reports of each attempt
- Add login attempt visualizations (success/fail over time)
- Add lockout/rate-limit simulation and compare before/after results
- Add unit tests for parsers and success/failure detection logic
