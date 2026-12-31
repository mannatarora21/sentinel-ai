# Sentinel AI

Spot cyber threats, see why they matter and decide what to do.

**Try it:** https://mannatarora21.github.io/sentinel-ai/

![Sentinel AI on a laptop and a phone](docs/sentinel-ai.png)

Every alert gets a risk score from 0 to 100. The risky ones wait for a person, who confirms the threat or marks it as a false alarm. The model can learn from those decisions.

## What it does

- Shows the last 24 hours as a clock, with one dot for each alert
- Puts the riskiest alerts first, with the facts behind each score
- Saves the evidence as JSON, PDF or PCAP (the PCAP is made from the alert, not from real network traffic)
- Keeps a watchlist of IP addresses and known weaknesses (CVEs)
- Reads alerts from a [Suricata](https://suricata.io) log file
- Has three roles: viewer, analyst and admin
- Records who did what, and when

## How the score works

| Part | Points | What it does |
| --- | --- | --- |
| XGBoost | up to 85 | Estimates how much the alert looks like a threat |
| Isolation Forest | 15 | Added when the alert is unlike the others |

Both look at four things: priority, attempts, data sent out and whether the device is new. An alert with 65 or more goes to review.

## Run it

You need Python 3.12 and Node.js 20.19 or newer.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python bootstrap.py
```

It asks you to choose a password for the user `mannatarora21`. Say `y` to load 48 example alerts. Then open http://127.0.0.1:8000.

On a Mac, XGBoost also needs `brew install libomp`.

To start it again later:

```sh
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Run the tests with `python -m pytest -q`.

## The online demo

GitHub Pages has no server, so the demo runs in your browser. It uses the same starting models, saved as JSON, and gives the same scores as the Python code. Alerts are made up and stay in your browser tab. Accounts, learning from reviews, PDF export and the assistant need the full app.

To build it, run `npm run build:demo` inside `frontend`. The files go to `online-demo`.

## Built with

React, TypeScript, Vite, D3, FastAPI, SQLite, scikit-learn and XGBoost.

## Good to know

- The models start from 900 made-up examples. They have not been tested on real attacks.
- Blocking is in practice mode, so decisions are saved but nothing is blocked. There is code for Windows Firewall, but it has only been tested with a stand-in.
- Reset emails, AbuseIPDB, VirusTotal and Shodan need your own keys. The assistant needs [Ollama](https://ollama.com).
- Run it on your own computer only. It is not ready for the open internet.

More detail is in [ARCHITECTURE.md](ARCHITECTURE.md).

By [Mannat Arora](https://github.com/mannatarora21)
