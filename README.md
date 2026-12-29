# CyberSentinel AI

[![tests](https://github.com/Namratha18-hub/cybersentinel-ai/actions/workflows/tests.yml/badge.svg)](https://github.com/Namratha18-hub/cybersentinel-ai/actions/workflows/tests.yml)

**Live demo:** https://cybersentinel-ai-5rbf.onrender.com (free hosting: the first visit after 15 idle minutes takes about a minute to wake up, and scan history resets whenever the service restarts)

A cyber threat detection platform that scans **URLs**, **emails** and **network traffic**, gives each scan a 0-100 risk score with a level (Low, Medium, High, Critical), explains why it was flagged, and shows everything on a live dashboard with instant alerts.

All models are trained on **real, published datasets** (none synthetic). The project reports its weaknesses openly; see "Results and limits".

## At a glance

```mermaid
flowchart LR
    U["React dashboard"] -- "HTTPS + login token" --> A["FastAPI"]
    U <-. "WebSocket alerts" .-> A
    A --> URL["URL scanner: character n-grams + blocklist + allowlist"]
    A --> EM["Email scanner: text model, every link checked by the URL scanner"]
    A --> NET["Network analysis: Random Forest on CIC-IDS2017 flows"]
    EM --> URL
    A --> DB[("SQLite or PostgreSQL: users, scans, feedback")]
```

| Module | Measured on | Result | Main caveat |
|---|---|---|---|
| URL | A different dataset (PhiUSIIL) that was never used for training | AUC 0.79; 1.1% of legitimate URLs flagged; 30% of phishing caught | Phishing that looks like an ordinary website is often missed |
| Email | Business email from 29 people never seen in training (713 emails) | 2.8% flagged (it was 66% before Enron emails joined the training data); phishing 99% and spam 97% caught on a same-collection held-out split (optimistic) | Old data, so treat it as a proof of concept |
| Network, known attacks | Held-out time blocks from CIC-IDS2017 | 98.7-100% detected at 1.5% false alarms | One lab network from 2017 |
| Network, unseen attacks | Each attack type hidden from training in turn | Median 64% detected (range 0-97%) | Behaves like a signature matcher |

All numbers are measured on held-out data. The strictest tests are the most reliable ones: a different dataset (URL), people never seen in training (email) and attack types hidden from training (network). Same-source held-out splits, such as 98.7-100% for known network attacks and 99% for phishing emails, are optimistic. The full tables, and what failed along the way, are under **Results and limits** below. To try the app, open the live demo and click **Continue as demo user**.
## Features

- **URL scanner:** character n-gram model, a public phishing blocklist and a trusted-site allowlist; shows which parts of the address raised the score.
- **Email scanner:** text model plus every link in the email checked by the URL scanner. Wording alone can never rate above Medium.
- **Network analysis:** upload a flow CSV (CIC-IDS2017 format) or run the demo samples; reports the share of suspicious flows and the attack types.
- **Dashboard (React):** risk gauge, reasons, live threat feed, charts, "mark as false positive" feedback.
- **Live alerts:** WebSocket pushes every High or Critical result to the dashboard immediately.
- **Accounts:** register and log in, or continue as a temporary demo user. Passwords are hashed with scrypt, sessions use signed tokens, and each user sees only their own scans, history and live alerts.
- **Storage:** SQLite by default; set `DATABASE_URL` to use PostgreSQL.

## Data sources

| Module | Dataset | Terms (check each source before reuse) |
|---|---|---|
| URL | Kaggle "Malicious URLs dataset" (benign, phishing, malware, defacement) | listed as CC0 on Kaggle |
| URL | PhiUSIIL Phishing URL dataset (UCI) | CC BY 4.0, cite the dataset paper listed on the UCI page |
| URL | Tranco top-sites list (benign domains) | research ranking, cite the Tranco paper |
| URL | Phishing.Database and OpenPhish feeds (phishing hosts, blocklist) | see each project's terms |
| Email | SpamAssassin public corpus (ham, spam) | public corpus |
| Email | Nazario phishing corpus (Hugging Face copy, 2018-2024) | CC BY-SA 4.0 |
| Email | Enron email dataset (CMU), 4,414-email sample from 149 people, used for training and testing | credit CMU and the CALO Project |
| Network | CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB) | public for researchers; cite Sharafaldin, Lashkari and Ghorbani, ICISSP 2018 |

## Results and limits

### URL model (final: character n-grams, 2-4)

The model went through five versions. The first four failed in ways only a second dataset revealed:

| Version | Result |
|---|---|
| 1. Hostname-only hand-made features (Tranco + Phishing.Database) | F1 0.77; 14.9% of benign URLs flagged |
| 2. Hand-made features on the Kaggle dataset | Validation macro-F1 0.80, but 91.5% of legitimate URLs from a second dataset (PhiUSIIL) were flagged |
| 3. Mixed sources, hand-made features | PhiUSIIL AUC 0.39 (ranking inverted); 85.9% of legitimate URLs flagged |
| 4. Feature ablation | PhiUSIIL AUC 0.44 (all features) up to 0.70 (host and path-content features) |
| 5. **Character n-grams (final)** | **Unseen dataset (PhiUSIIL): AUC 0.79; 1.1% of legitimate URLs flagged; 30% of phishing caught** |

Final model on held-out domains (all sources), threshold set for about 2% false alarms: test AUC 0.895. Benign URLs flagged: Kaggle 1.9%, PhiUSIIL 0.8%, Tranco 2.4%. Detection: malware 80%, defacement 62%, phishing 65% (Phishing.Database), 41% (PhiUSIIL), 28% (Kaggle).

### Email model (experimental)

Trained on SpamAssassin (ham and spam), the Nazario phishing corpus (2018-2024) and a sample of 4,414 Enron business emails from 149 people. Whole Enron people are held out for testing (29 people, 713 emails), and corpus-specific words (company name, the collector's mailbox name, HTML and CSS terms) are masked before training.

| Test | Result |
|---|---|
| Normal business email from people never seen in training (713 emails) | 2.8% flagged |
| Tricky legitimate email (SpamAssassin hard_ham, 35 emails) | 14% flagged (5 emails) |
| Phishing caught (same-collection split, optimistic) | 99% |
| Spam caught (same-collection split, optimistic) | 97% |

How this changed: before Enron emails were added to training, **66%** of 4,414 unseen Enron emails were flagged, and the earlier 98% macro-F1 only showed that the model could tell which corpus an email came from. Masking the corpus words changed the false-alarm rate by only 0.3 points, so the improvement is not from the word "enron".

Caveats: the held-out people come from the same 1999-2002 company, so vocabulary such as "gas" may still help; a few collection leftovers (for example "org" from the collector's domain) still carry weight; phishing comes from a single collection; and modern newsletters, receipts and bank notices are untested. In the live scanner, wording alone never rates above Medium, and High or Critical needs a dangerous link or urgent wording together with links.
### Network model (CIC-IDS2017)

Random Forest, split by time blocks of 2,000 flows so no attack burst appears in both train and test; alert threshold set at 1% false alarms on normal traffic (actual 1.5%).

| Attack | Detected | Test flows |
|---|---|---|
| Bot | 100% | 448 |
| Brute force (FTP and SSH) | 100% | 1,489 |
| DDoS | 100% | 14,084 |
| PortScan | 100% | 8,846 |
| DoS | 98.9% | 16,193 |
| Web attack | 98.7% | 159 |

Removing `Destination Port` (a possible shortcut) leaves AUC at 0.9986. An Isolation Forest trained on normal traffic only (no labels) reaches AUC 0.78 but catches only 0-20% of attacks.

### Network model on attacks it has never seen

The table above measures attack types that were in the training data. To test generalisation, each attack type was held out of training in turn (a smaller model with 40 trees and capped samples; alert threshold set for 1% false alarms on normal traffic) and then scored on the hidden attack. This is the "Unseen attack types" test:

| Held-out attack | Detected |
|---|---|
| DoS slowloris | 97% |
| Web attack XSS | 96% |
| Web attack brute force | 86% |
| DoS Slowhttptest | 70% |
| FTP-Patator | 64% |
| DDoS | 64% |
| DoS GoldenEye | 56% |
| DoS Hulk | 50% |
| SSH-Patator | 7% |
| PortScan | 1% |
| Bot | 0% |

Median 64%, mean 54%. Normal-traffic false alarms stayed between 0.6% and 0.9% in every run.

Reading: detection of unfamiliar attacks is partial and uneven. The model catches attacks that resemble ones it has seen, but misses attacks whose individual flows look like normal traffic. A port scan is many tiny flows that look harmless one at a time, and bot traffic is low-volume. Catching those needs features computed across many flows from the same source over time, which this per-flow dataset does not provide. Treat the 98-100% figures as detection of attack types present in the training data, not of new attacks.
## Limitations

- URL text alone cannot see page content or domain age; phishing that looks like an ordinary site is often missed.
- The email data is old and uneven (2002-2005 mailing lists, 1999-2002 corporate email, 2018-2024 phishing from one collection), so the email scanner is a proof of concept.
- The network model behaves like a signature matcher: it detects attack types it was trained on, and in a leave-one-attack-out test it caught a median of 64% of unseen attacks (range 0-97%).
- CIC-IDS2017 comes from one lab network in 2017, each attack ran once, and published research has found labelling errors in it. About 44% of the test flows are attacks, which is far more than on a real network. Results show performance on this benchmark, not on a live network. Infiltration and Heartbleed were dropped (47 flows).
- The traffic simulator in `tools/` uses training URLs and is for demos only.
- Password reset works through a single-use link that expires after 30 minutes. It is emailed when SMTP settings are configured; otherwise the link is only written to the server log. There is no email verification. On free hosting the database is temporary, so accounts and scan history are wiped whenever the service restarts.

## Run it

    python -m venv venv
    venv\Scripts\activate
    python -m pip install -r requirements.txt
    python -m uvicorn backend.app.main:app --reload
    (second terminal)  cd frontend ; npm install ; npm run dev

Open http://localhost:5173. The datasets are not in the repository; the scripts in `ml/` rebuild everything from the original sources. The three small trained models used by the live demo (about 19 MB) are in `deploy_assets/`, together with the blocklist and a small replay sample. Tests: `python -m pytest tests -q`.

## API

`POST /auth/register`, `POST /auth/login`, `POST /auth/demo`, `POST /auth/forgot`, `POST /auth/reset`, `GET /auth/me`, `POST /scan/url`, `POST /scan/email`, `POST /scan/network`, `POST /scan/network/sample`, `GET /threats`, `GET /scans`, `GET /scans/{id}`, `GET /stats`, `POST /feedback`, `WS /ws/alerts`. All scan endpoints need the token returned by the login endpoints. Interactive docs at http://127.0.0.1:8000/docs.

## Screenshots

![Dashboard](docs/dashboard.png)
![Email scan](docs/email.png)
![Network analysis](docs/network.png)
