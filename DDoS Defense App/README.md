# DDoS Defense App

## Prerequisites

- Windows
- Python 3.10 or later
- Npcap installed in WinPcap-compatible mode

## Setup

Open PowerShell in this folder:

```powershell
cd "C:\Users\Sevinda Herath\Desktop\ddos-defense-system\DDoS Defense App"
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Start

```powershell
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`.

An optional exact adapter name can be set if Npcap captures on the wrong interface:

```powershell
$env:NETWORK_INTERFACE = "Wi-Fi"
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Or use the provided Windows launcher:
.\run_windows.bat
```powershell
.\run_windows.bat
```
