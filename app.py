"""TrustGuard - AI fraud/scam message detector (English / Hindi / Marathi).
Open-weight AI: Mistral 7B (Mistral AI, Apache-2.0) served locally by Ollama.
Hybrid: regex risk signals + LLM reasoning, with rules-only fallback."""
import json, logging, os, re
import requests
from flask import Flask, jsonify, request, send_from_directory

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
MODEL = os.getenv("TRUSTGUARD_MODEL", "mistral")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("trustguard")
app = Flask(__name__, static_folder="static")

# ---- NEW: language support -------------------------------------------------
LANG_NAMES = {"en": "English", "hi": "Hindi", "mr": "Marathi"}  # used in the LLM prompt

# NEW: rule label (English key) -> translation, so rule-based flags work in every language
LABELS = {
    "urgency language": {"hi": "जल्दबाज़ी का दबाव", "mr": "घाईचा दबाव"},
    "account threat": {"hi": "खाता बंद होने की धमकी", "mr": "खाते बंद होण्याची धमकी"},
    "KYC / verification bait": {"hi": "KYC / सत्यापन का झांसा", "mr": "KYC / पडताळणीचे आमिष"},
    "suspicious link": {"hi": "संदिग्ध लिंक", "mr": "संशयास्पद लिंक"},
    "prize / lottery bait": {"hi": "इनाम / लॉटरी का लालच", "mr": "बक्षीस / लॉटरीचे आमिष"},
    "requests money or credentials": {"hi": "पैसे या गोपनीय जानकारी की मांग", "mr": "पैसे किंवा गोपनीय माहितीची मागणी"},
    "fake authority": {"hi": "नकली अधिकारी बनकर संदेश", "mr": "खोटे अधिकारी असल्याचा आव"},
}
# NEW: fixed fallback sentences (used when the LLM is offline)
FALLBACK = {
    "en": ("Flagged signals: {x}.", "No common scam signals found."),
    "hi": ("पाए गए खतरे के संकेत: {x}।", "कोई आम स्कैम संकेत नहीं मिला।"),
    "mr": ("आढळलेले धोक्याचे संकेत: {x}.", "सामान्य स्कॅमचे कोणतेही संकेत आढळले नाहीत."),
}
# ----------------------------------------------------------------------------

# (label, regex, weight)  - labels stay English here; translated on output
RULES = [
    ("urgency language", r"\b(urgent|immediately|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|act now|expires? (today|soon)|final notice)\b", 15),
    ("account threat", r"\b(blocked|suspended|deactivated|frozen|will be closed)\b", 15),
    ("KYC / verification bait", r"\b(kyc|verify your|re-?verify|update your (pan|aadhaar|account|details))\b", 20),
    ("suspicious link", r"(https?://\S+|bit\.ly|tinyurl|\b[\w-]+\.(xyz|top|click|info|cc|in\.net)\b)", 20),
    ("prize / lottery bait", r"\b(you('ve)? won|winner|lottery|prize|lucky draw|congratulations)\b", 25),
    ("requests money or credentials", r"\b(send money|processing fee|registration fee|gift card|share (your )?(otp|pin|cvv|password)|enter (your )?(pin|cvv|password))\b", 25),
    ("fake authority", r"\b(rbi|income tax|customs|cbi|police|microsoft support)\b", 10),
]
SAFE = [("warns not to share OTP", r"do not share|never share|don'?t share", -20)]


def rule_scan(text):
    t, score, factors = text.lower(), 0, []
    for label, pat, w in RULES:
        if re.search(pat, t):
            score += w
            factors.append(label)
    for label, pat, w in SAFE:
        if re.search(pat, t):
            score += w
    return max(0, min(100, score)), factors


# CHANGED: prompt now has {lang}; JSON keys stay English, values follow the language
PROMPT = """You are a fraud analyst. Classify the message as scam/phishing or legitimate.
Reply ONLY with JSON: {{"fraud_score": <0-100>, "risk_factors": [<short strings>], "explanation": "<2 sentences, plain language>"}}
IMPORTANT: Even if the message is in another language, write the "explanation" and EVERY item in "risk_factors" ONLY in {lang} (no English sentences; brand names and words like KYC, OTP, PIN may stay). Keep the JSON keys in English.
Scams: fake KYC/bank alerts, lottery/prize, urgent payment, credential/OTP requests, odd links, impersonation.
Legit: normal OTP notices that warn not to share, delivery updates, ordinary chat, no links or pressure.
Message: \"\"\"{msg}\"\"\""""


def is_in_lang(text, lang):
    """NEW: True if the text is mostly in the right script (Devanagari for Hindi/Marathi)."""
    if lang == "en":
        return True
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return False
    return sum("\u0900" <= c <= "\u097f" for c in letters) / len(letters) > 0.5


def translate(text, lang):
    """NEW: ask the same local model to translate text (used only if it answered in the wrong language)."""
    r = requests.post(OLLAMA_URL, timeout=90, json={
        "model": MODEL, "stream": False, "options": {"temperature": 0},
        "prompt": f"Translate into {LANG_NAMES[lang]}. Reply with ONLY the translation:\n{text}"})
    r.raise_for_status()
    return r.json()["response"].strip()


def ask_llm(text, lang="en"):
    r = requests.post(OLLAMA_URL, timeout=90, json={
        "model": MODEL, "prompt": PROMPT.format(msg=text[:2000], lang=LANG_NAMES[lang]),
        "stream": False, "format": "json", "options": {"temperature": 0}})
    r.raise_for_status()
    d = json.loads(r.json()["response"])
    score = max(0, min(100, int(d["fraud_score"])))
    factors = [str(x) for x in d.get("risk_factors", [])][:6]
    expl = str(d.get("explanation", ""))
    # NEW: safety net - if the model answered in English, translate it
    if lang != "en":
        try:
            if not is_in_lang(expl, lang):
                expl = translate(expl, lang)
            if factors and not all(is_in_lang(f, lang) for f in factors):
                parts = [p.strip() for p in translate(" | ".join(factors), lang).split("|")]
                factors = parts if len(parts) == len(factors) else []
        except Exception as e:
            log.warning("translation failed: %s", e)
    return score, factors, expl


def analyze(text, lang="en"):  # CHANGED: takes lang (default keeps eval.py working)
    if lang not in LANG_NAMES:
        lang = "en"
    r_score, r_keys = rule_scan(text)
    # NEW: translate rule labels (English stays as-is)
    r_factors = [LABELS.get(k, {}).get(lang, k) for k in r_keys]
    try:
        l_score, l_factors, expl = ask_llm(text, lang)
        score = round(0.6 * l_score + 0.4 * r_score)
        factors = list(dict.fromkeys(r_factors + l_factors))
        engine = f"{MODEL} (open-weight LLM) + rules"
        if not is_in_lang(expl, lang):  # NEW: still wrong language -> fixed sentence
            found, none = FALLBACK[lang]
            expl = found.format(x=", ".join(factors)) if factors else none
    except Exception as e:  # Ollama down / bad JSON -> degrade gracefully
        log.warning("LLM unavailable, rules only: %s", e)
        score, factors, engine = r_score, r_factors, "rules only (LLM offline)"
        found, none = FALLBACK[lang]  # NEW: fallback explanation in chosen language
        expl = found.format(x=", ".join(factors)) if factors else none
    cls = "fraud" if score >= 50 else "legitimate" if score <= 30 else "uncertain"
    return {"fraud_score": score, "classification": cls,
            "risk_factors": factors, "explanation": expl, "engine": engine}


@app.post("/analyze-message")
def analyze_message():
    body = request.get_json(silent=True) or {}
    msg = (body.get("message") or "").strip()
    if not msg:
        return jsonify(error="'message' is required"), 400
    res = analyze(msg, body.get("language", "en"))  # CHANGED: reads "language"
    log.info("score=%s cls=%s lang=%s", res["fraud_score"], res["classification"], body.get("language", "en"))
    return jsonify(res)


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


if __name__ == "__main__":
    app.run(port=5000, debug=True)