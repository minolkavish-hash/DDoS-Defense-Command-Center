# DDoS Traffic Simulator

## Prerequisites

- Windows
- Python 3.10 or later
- The DDoS Defense App running at `http://127.0.0.1:8000`

## Setup

Open PowerShell in this folder:

```powershell
cd "C:\Users\Sevinda Herath\Desktop\ddos-defense-system\DDoS Simulator"
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Run

```powershell
python traffic_simulator.py --url http://127.0.0.1:8000/ --duration 30 --rate 10 --concurrency 5
```

The target must be localhost or an explicitly authorised private address.

For an authorised private target:

```powershell
python traffic_simulator.py --url http://192.168.1.100:8000/ --allow-cidr 192.168.1.0/24
```

Press `Ctrl+C` to stop. The terminal reports requests sent, successful requests, failed requests, current RPS and average RPS.

Limits: 300 seconds, 30 requests/second and 20 concurrent requests.
