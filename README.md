# Dấu Vết · SOC alert triage

Dấu Vết is the second project in my SOC portfolio. It combines alerts from [Windows Threat Hunting](https://github.com/Cuong-VnC/windows-threat-hunting) with local indicator lists and reputation data from VirusTotal, AbuseIPDB and ThreatFox.

The two exercises below cover a review of three Windows training events and a scoring experiment with 150 public indicators of compromise (IOCs).

Python 3.11 · Streamlit · SQLite · Vietnamese interface · v1.4

[Three-event investigation](reports/v14/Dieu-tra-3-log.md) · [Five IOC case studies](reports/v14/Nghien-cuu-IOC.md) · [Screenshots](docs/Screenshots.md) · [Demo in Vietnamese](docs/Demo.md)

## Investigation highlights

| Question | Evidence and decision |
| --- | --- |
| Should an analyst block a high-scoring IP? | **D120** scored 70/100, yet its reference label came from GitHub Meta. The address was associated with a CDN. The analyst needs the requested domain, process and time before deciding how to handle a specific connection. |
| Can a lower threshold recover every missed indicator? | **18 of 29 misses** were hashes with no matching results. Changing the threshold cannot recover them. The next step is to find independent file evidence. |
| Do three events in four seconds prove compromise? | Events **1102, 4698 and 4104** share a host and logon session in the training data. The [investigation report](reports/v14/Dieu-tra-3-log.md) identifies the records needed to distinguish maintenance or training from unauthorized activity. |

![Review of D120 with conflicting evidence from VirusTotal and AbuseIPDB](screenshots/v14-ioc.png)

## Run the demo

The included cases, threshold analysis and Windows examples work offline once dependencies are installed. No API keys are required for the walkthrough.

**Windows PowerShell** with Python 3.11 and the Python launcher installed

```powershell
.\scripts\start.ps1
```

**Manual setup** from the project root in a Python 3.11 environment

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

For manual setup on Windows, replace the activation line with `.\.venv\Scripts\Activate.ps1`. Open [the local dashboard](http://127.0.0.1:8502). A clean installation starts on **Đánh giá**, which displays saved measurements.

| Workspace | Try it |
| --- | --- |
| Phân tích IOC | Compare D120 with D035. Inspect the supporting evidence and uncertainty, then record a decision with a reason. |
| Thử ngưỡng | Move the threshold from 50 to 45. Open the four changed cases and export the recalculated CSV. |
| Tình huống | Read the five case studies, then jump back to the corresponding evidence. |
| Điều tra log | Select each of the three training events. Review the evidence ID, MITRE ATT&CK mapping and hypotheses. |
| Báo cáo | Select two or three events. Preview and download Markdown. Including saved decisions is optional. |

To test intake separately, choose **Nhập dữ liệu → 30 IOC mẫu → Bắt đầu phân tích**. Inspect results in **Hàng đợi**. Repeat with **Mẫu Project 1** to import five training alerts. The incident report focuses on three of those five events.

## Evaluation

The v1.4 analysis reuses the [v1.3 online results](reports/v13/online150.csv) from 19 December 2026. The sample includes 75 risk references and 75 controls, evenly distributed across IPv4, domain, URL, MD5 and SHA-256. The original run made 300 fresh lookups and four follow-up requests to verify a vendor-label fix.

| Threshold | Alerts | TP | FP | FN | TN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 30 | 56 | 53 | 3 | 22 | 72 | 94.6% | 70.7% | 80.9% |
| 45 | 51 | 50 | 1 | 25 | 74 | 98.0% | 66.7% | 79.4% |
| **50 (default)** | **47** | **46** | **1** | **29** | **74** | **97.9%** | **61.3%** | **75.4%** |
| 60 | 46 | 45 | 1 | 30 | 74 | 97.8% | 60.0% | 74.4% |

At 45, the additional detections were D009, D060, D076 and D084. The experiment leaves the operational threshold at **50**. The next test would use indicators from a different time period to check whether the gain holds.

**Limitations.** The 49 unscored indicators count as no alert in these metrics. ThreatFox returned no matches across 120 applicable lookups. Controlled tests cover the positive-response UI. The [v1.2 experiment](docs/v12.md) used 300 indicators and a different lookup policy.

![Threshold 45 with confusion matrix, precision–recall curve and four changed decisions](screenshots/v14-threshold45.png)

[Evaluation method](docs/v14.md) · [Online validation](docs/v13.md) · [Saved evidence](reports/v14/evidence.json) · [Offline checks](reports/validation.md)

## How it works

```mermaid
flowchart TD
    A[Windows alerts or manual indicators] --> B[Validate and deduplicate]
    B --> C{Disclosure allowed?}
    C -->|No| D[Keep event context and reason]
    C -->|Yes| E[Local lists and cache]
    E -->|Approved lookups| F[Reputation providers]
    E --> G[Score evidence]
    F --> G
    D --> H[Analyst review]
    G --> H
    H --> I[JSON and CSV]
    J[Three training records] --> K[Investigation and Markdown report]
```

The app preserves the original severity and evidence IDs. A score of 75 or higher with two positive direct sources can raise priority to Critical. Reports older than 30 days remain visible and contribute no points. Both a measured zero and missing evidence can warrant investigation.

[Architecture](docs/01-Kien-truc.md) · [Data model](docs/02-Du-lieu.md) · [SQLite schema](config/schema.sql) · [Input schema](config/alerts.schema.json)

## Optional live lookups

Copy `.env.example` to `.env` locally. Fill in the required provider keys and set `INTERNAL_DOMAINS` to private suffixes. Restart the dashboard. In **Nguồn tra cứu**, refresh the local lists if needed. In **Nhập dữ liệu**, enable **Tra cứu qua API** to inspect the planned recipients before approving a lookup. Local matches are skipped when local-first mode is enabled.

Read the terms for [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api), [AbuseIPDB](https://docs.abuseipdb.com/api/v2), and [ThreatFox](https://threatfox.abuse.ch/api/). Use only public indicators you are authorized to share. The application queries reputation services without visiting the submitted URLs or uploading files. See [data handling](SECURITY.md).

## Verification

Run the following from the project root with the virtual environment activated.

```bash
python -m pytest -q
python scripts/verify14.py
python scripts/verify12.py
```

The UI replay checks 150 profiles, five studies and three event views with network requests blocked. To repeat the browser test on Windows with Microsoft Edge installed, run the following commands.

```powershell
python -m pip install -r requirements-dev.txt
python scripts/smoke.py
```

[GitHub Actions](.github/workflows/tests.yml) runs the offline suite on a fresh checkout. The separate Edge test exercises navigation, saved decisions and two- and three-event Markdown downloads. See [verification notes](docs/v14.md) for the commands that regenerate files.

## Data and attribution

The repository includes selected fields from public reputation results and sample alerts. The original 150 network and file indicator values, raw event collection, SQLite history and credentials are excluded from the evaluation snapshot. The separate [M-002 example](reports/v13/M-002.html) includes public file hashes. Download HTML files to view them locally, including the [offline gallery](Giao-dien-Project-2.html).

[Project 1 attribution](docs/Project1-NOTICE.txt) and [license text](docs/Project1-LICENSE.txt) accompany the upstream material. External feeds and services retain their own terms.
