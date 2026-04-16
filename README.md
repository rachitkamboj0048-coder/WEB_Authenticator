# AI-Powered Phishing Detection + ML-Based NIDS

This project combines two ML-powered security modules:
- **Phishing URL Detection** from URL-only features (privacy-preserving)
- **Network Intrusion Detection System (NIDS)** for multi-class traffic classification

## Project Structure

```text
DTI/
├── backend/
│   ├── app.py
│   ├── data/
│   │   ├── phishing_urls.csv
│   │   └── nsl_kdd_sample.csv
│   ├── logs/
│   ├── models/
│   ├── routes/
│   │   ├── nids_routes.py
│   │   ├── phishing_routes.py
│   │   └── train_routes.py
│   └── utils/
│       ├── feature_extractor.py
│       ├── logger.py
│       ├── model_loader.py
│       └── preprocess.py
├── frontend/
│   ├── css/
│   │   └── styles.css
│   ├── js/
│   │   └── app.js
│   └── index.html
├── ml/
│   ├── artifacts/
│   ├── nids/
│   │   └── train_nids.py
│   └── phishing/
│       └── train_phishing.py
├── requirements.txt
└── run.py
```

## Features

### 1) Phishing URL Detection
- Input: URL from user
- Features extracted from URL only:
  - URL length
  - Special character count
  - IP address presence
  - HTTPS usage
  - Subdomain count
  - Domain age days (mock deterministic value)
- Model: Random Forest
- Output: `Phishing` or `Legitimate` with probability score

### 2) NIDS
- Input: CSV upload or simulated network records
- Feature set:
  - protocol type
  - duration
  - packet count
  - byte count
  - error rate
  - connection stats (`connection_count`)
- Preprocessing:
  - Missing value handling
  - One-hot encoding for categorical feature
  - Numeric scaling
- Model: Random Forest (multi-class)
- Classes: `Normal`, `DoS`, `Probe`, `R2L`, `U2R`
- Output: label, confidence, and malicious alert

## API Endpoints

- `POST /predict-url`
  - Body:
    ```json
    { "url": "https://example.com/login" }
    ```
- `POST /predict-traffic`
  - Body:
    ```json
    {
      "records": [
        {
          "protocol_type": "tcp",
          "duration": 2,
          "packet_count": 12,
          "byte_count": 1500,
          "error_rate": 0.01,
          "connection_count": 2
        }
      ]
    }
    ```
- `POST /train-models`
  - Trains both phishing and NIDS models.

## Run Locally

1. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Train models:
   ```bash
   python ml/phishing/train_phishing.py
   python ml/nids/train_nids.py
   ```
4. Start Flask app:
   ```bash
   python run.py
   ```
5. Open in browser:
   - [http://127.0.0.1:5000](http://127.0.0.1:5000)

## Notes

- Replace sample CSVs in `backend/data/` with real Kaggle phishing and NSL-KDD datasets using the same column names.
- Optional additions (DB/auth) can be added without changing API contracts.
