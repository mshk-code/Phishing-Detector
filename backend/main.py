from pathlib import Path

import joblib
from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import database
from features import analyze

BASE = Path(__file__).parent
MODEL_FILE = BASE / "model.pkl"
# Only load a model file that you trained yourself: pickle files can run code.
model = joblib.load(MODEL_FILE) if MODEL_FILE.exists() else None
database.init()

router = APIRouter(prefix="/api")  # include this router in Scam Shield AI


class ScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


@router.post("/scan")
def scan(req: ScanRequest):
    try:
        result = analyze(req.url)
    except ValueError as e:
        raise HTTPException(400, str(e))

    result["ml_probability"] = None
    if model is not None:
        prob = float(model.predict_proba([req.url.strip().lower()])[0][1])
        result["ml_probability"] = round(prob * 100)
        # The model can raise a score but never hide what the rules found.
        result["score"] = max(result["score"], round(0.6 * result["score"] + 40 * prob))

    score = result["score"]
    result["verdict"] = "High risk" if score >= 60 else "Suspicious" if score >= 30 else "Low risk"

    # Query strings and credentials are left out of history.
    parts = result["parts"]
    safe_url = parts["subdomain"] + "." if parts["subdomain"] else ""
    safe_url += parts["domain"] + parts["path"].split("?")[0]
    database.save(safe_url, score, result["verdict"])
    return result


@router.get("/history")
def history():
    return database.recent()


app = FastAPI(title="Phishing URL Detector")
app.include_router(router)
app.mount("/", StaticFiles(directory=BASE.parent / "frontend", html=True), name="frontend")
