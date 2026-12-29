# NetVuln & CTI Dashboard

A lightweight, full-stack **Network Vulnerability Scanner & Cyber Threat Intelligence (CTI) Dashboard** built with Python and Flask. It unifies safe port scanning, automated risk scoring with remediation guidance, IP reputation lookups, batch CSV log analysis, and live risk visualization in a single browser-based interface.

![NetVuln & CTI Dashboard](dashboard.png)

> *Save a screenshot of your running dashboard as `dashboard.png` in the project root folder to display it here.*

---

## Key Features

- **Safe Port Scanner** – Scans target hosts/IPs (e.g., `127.0.0.1` / `localhost`) using Python's `socket` module to detect open ports, identify running services, assign **High / Medium / Low** risk ratings, and display actionable remediation recommendations.
- **CTI IP Reputation Lookup** – Evaluates individual IP addresses against threat-intelligence data (AbuseIPDB) to return a risk score (`0–100`), total abuse reports, country, and data source.
- **Batch CSV Traffic Analysis** – Upload network traffic `.csv` logs (auto-detecting `dst_ip`, `ip`, or `destination_ip` columns) to extract unique IPs and run bulk reputation checks.
- **Live Risk Visualization & KPI Cards** – Dynamic **Chart.js** doughnut chart and four summary KPI cards (**Total, High, Medium, Low**) that update in real time after every scan, lookup, or CSV upload.
- **Report Exports** – One-click CSV report downloads (`/api/export/scan` and `/api/export/cti`) for both port scan findings and batch CTI results.
- **Modern UI/UX** – Persistent **Light / Dark theme toggle** (`localStorage`), quick-fill target IP chips, loading states to prevent duplicate requests, Clear buttons, and one-click **Copy Summary** to clipboard.

---

## Tech Stack

- **Backend:** Python 3, Flask (`socket`, `csv`, `io`)
- **Frontend:** HTML5, CSS3, JavaScript (Fetch API), Chart.js
- **Threat Intelligence:** AbuseIPDB API (with graceful fallback/mock support)

---

## Project Structure

```text
netvuln-cti-dashboard/
├── app.py                  # Flask server, API routes, and CSV export endpoints
├── scanner.py              # Safe socket-based port scanner & remediation mapping
├── cti_lookup.py           # IP reputation lookup module (AbuseIPDB integration)
├── sample_traffic.csv      # Sample CSV log for testing batch CTI analysis
├── requirements.txt        # Python dependencies
├── static/
│   └── style.css           # Dashboard styling & Light/Dark mode overrides
└── templates/
    └── index.html          # UI layout, KPI cards, Chart.js logic, and fetch handlers
```

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Renders the NetVuln & CTI Dashboard UI |
| `POST` | `/api/scan` | Runs a port scan against the provided target IP/hostname |
| `POST` | `/api/cti` | Checks reputation for a single IP address |
| `POST` | `/api/cti/upload` | Parses an uploaded `.csv` log and checks unique IPs in bulk |
| `GET` | `/api/export/scan` | Downloads the latest port scan results as `scan_report.csv` |
| `GET` | `/api/export/cti` | Downloads the latest batch CTI results as `cti_report.csv` |

---

## Local Setup & Usage

1. **Clone the repository**
   ```bash
   git clone [https://github.com/Sureka-MJ/netvuln-cti-dashboard.git](https://github.com/Sureka-MJ/netvuln-cti-dashboard.git)
   cd netvuln-cti-dashboard
   ```

2. **Create and activate a virtual environment**
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application**
   ```bash
   python app.py
   ```

5. **Open in your browser**
   Navigate to `http://127.0.0.1:5000`

---

## Planned Enhancements

- Persistent scan and lookup history using **SQLite**
- Configurable port ranges and input validation via `ipaddress`
- Search and risk-level filtering for batch CSV results

---

## License

This project is intended for **educational and authorized defensive security testing only**. Always obtain permission before scanning networks or hosts you do not own.