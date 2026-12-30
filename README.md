# Phishing URL Detection System

## Run
    cd backend
    python -m venv venv
    source venv/bin/activate        # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    uvicorn main:app --reload

Open http://127.0.0.1:8000 (API docs at /docs).

## Train the ML model (optional)
Prepare `urls.csv` with columns `url,label` (1 = phishing, 0 = safe), then run `python train.py urls.csv`.
Sources: PhiUSIIL dataset (UCI, check its label meaning: flip if 1 means legitimate), PhishTank, Tranco.
Include full safe URLs with paths, or the model learns that any path means phishing.

## Add to Scam Shield AI
Copy `features.py`, `database.py` and `main.py` (rename it `url_scanner.py`) into your backend, delete its last three lines (the standalone app), then call `app.include_router(router)`.

## Limits
No page content, WHOIS age, certificate or blocklist checks. The brand and suffix lists are short.
Add authentication and rate limiting before public use; history is shared by all visitors.
