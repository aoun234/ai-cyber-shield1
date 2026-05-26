from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
from bs4 import BeautifulSoup
import google.generativeai as genai
import socket
import os
from dotenv import load_dotenv
from typing import List
import itertools
import time
import re

load_dotenv()

# ========== KEY MANAGER (unchanged) ==========
class GeminiKeyManager:
    def __init__(self, api_keys: List[str], model_names: List[str]):
        if not api_keys:
            raise ValueError("At least one API key required.")
        if not model_names:
            model_names = ["gemini-2.0-flash-lite"]
        self.api_keys = api_keys
        self.model_names = model_names
        self.current_key_idx = 0
        self.current_model_idx = 0
        print(f"[INFO] Loaded {len(api_keys)} keys and {len(model_names)} models.")

    def _get_next_key(self):
        self.current_key_idx = (self.current_key_idx + 1) % len(self.api_keys)
        return self.api_keys[self.current_key_idx]

    def _get_next_model(self):
        self.current_model_idx = (self.current_model_idx + 1) % len(self.model_names)
        self.current_key_idx = 0
        return self.model_names[self.current_model_idx]

    def call(self, prompt: str, max_attempts: int = 10) -> str:
        attempts = 0
        initial_key_idx = self.current_key_idx
        initial_model_idx = self.current_model_idx
        while attempts < max_attempts:
            key = self.api_keys[self.current_key_idx]
            model_name = self.model_names[self.current_model_idx]
            try:
                genai.configure(api_key=key)
                model = genai.GenerativeModel(model_name)
                print(f"[INFO] Trying key {key[:10]}... with {model_name}")
                response = model.generate_content(prompt)
                return response.text
            except Exception as e:
                error_str = str(e)
                if "429" in error_str or "RESOURCE_EXHAUSTED" in error_str:
                    delay_match = re.search(r'retry in (\d+(?:\.\d+)?) seconds', error_str)
                    if delay_match:
                        delay = float(delay_match.group(1))
                        print(f"[WARN] Quota exhausted for {model_name} with key {key[:10]}. Waiting {delay}s.")
                        time.sleep(delay)
                    else:
                        print(f"[WARN] Quota exhausted for {model_name} with key {key[:10]}. Switching immediately.")
                    self._get_next_key()
                    if self.current_key_idx == initial_key_idx:
                        print(f"[INFO] All keys exhausted for {model_name}. Switching to next model.")
                        self._get_next_model()
                        initial_key_idx = self.current_key_idx
                else:
                    print(f"[ERROR] Non-quota error: {e}. Switching key.")
                    self._get_next_key()
                attempts += 1
                continue
        raise Exception("All keys and models exhausted. No quota left.")

# ========== LOAD KEYS ==========
ALL_API_KEYS = [
    os.getenv("GEMINI_KEY_1"),
    os.getenv("GEMINI_KEY_2"),
    os.getenv("GEMINI_KEY_3"),
]
ALL_API_KEYS = [k for k in ALL_API_KEYS if k]
if not ALL_API_KEYS:
    raise ValueError("❌ No Gemini API keys found. Set GEMINI_KEY_1, GEMINI_KEY_2, GEMINI_KEY_3")

MODEL_NAMES = [
    "gemini-2.0-flash-lite",
    "gemini-2.5-flash",
    "gemini-2.0-flash",
]
key_manager = GeminiKeyManager(ALL_API_KEYS, MODEL_NAMES)

# ========== FASTAPI APP ==========
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ========== PYDANTIC MODELS ==========
class ScanRequest(BaseModel):
    url: str

class ChatRequest(BaseModel):
    message: str

class Vulnerability(BaseModel):
    type: str
    risk: str
    attack: str = ""
    impact: str = ""
    fix: str = ""

class ScanResponse(BaseModel):
    url: str
    vulnerabilities: List[Vulnerability]
    score: int

class ChatResponse(BaseModel):
    reply: str

# ========== SCANNING FUNCTIONS ==========
def check_sql_injection(url: str, session):
    findings = []
    payloads = ["'", "' OR 1=1--", "\"", "'; DROP TABLE users--"]
    errors = ["mysql", "sql syntax", "oracle", "sqlite"]
    if "?" in url:
        base, params = url.split("?", 1)
        parts = params.split("&")
        for part in parts:
            if "=" in part:
                key, _ = part.split("=")
                for p in payloads:
                    test_url = f"{base}?{key}={p}"
                    try:
                        r = session.get(test_url, timeout=5)
                        text = r.text.lower()
                        if any(err in text for err in errors):
                            findings.append(f"SQLi risk in {key}")
                    except:
                        pass
    return list(set(findings))

def check_xss(url: str, session):
    findings = []
    payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]
    if "?" in url:
        base, params = url.split("?", 1)
        parts = params.split("&")
        for part in parts:
            if "=" in part:
                key, _ = part.split("=")
                for p in payloads:
                    test_url = f"{base}?{key}={p}"
                    try:
                        r = session.get(test_url, timeout=5)
                        if p in r.text:
                            findings.append(f"XSS risk in {key}")
                    except:
                        pass
    return list(set(findings))

def scan_ports(domain: str):
    ports = [80, 443, 22, 3306]
    open_ports = []
    for p in ports:
        try:
            s = socket.socket()
            s.settimeout(1)
            if s.connect_ex((domain, p)) == 0:
                open_ports.append(p)
            s.close()
        except:
            pass
    return open_ports

def detect_cms(html: str):
    html = html.lower()
    if "wp-content" in html:
        return "WordPress"
    if "shopify" in html:
        return "Shopify"
    if "joomla" in html:
        return "Joomla"
    if "drupal" in html:
        return "Drupal"
    return "Unknown"

def get_ai_explanation(vuln_type: str):
    prompt = f"""You are a cybersecurity expert. Explain the following vulnerability in EXACT format:

Vulnerability: {vuln_type}

Attack: (one line description of attack)
Impact: (one line what damage can happen)
Fix: (one line how to fix)

Do not add any extra text."""
    try:
        text = key_manager.call(prompt)
        text = text.strip()
        attack = impact = fix = ""
        for line in text.split('\n'):
            line = line.strip()
            if line.startswith("Attack:"):
                attack = line.replace("Attack:", "").strip()
            elif line.startswith("Impact:"):
                impact = line.replace("Impact:", "").strip()
            elif line.startswith("Fix:"):
                fix = line.replace("Fix:", "").strip()
        if not attack:
            attack = text[:100]
        if not impact:
            impact = "Data breach or system compromise."
        if not fix:
            fix = "Apply security patches and input validation."
        return attack, impact, fix
    except Exception as e:
        print(f"AI error: {e}")
        return "AI explanation unavailable", "Check API key/quota", "Contact support."

def chat_response(message: str):
    prompt = f"You are a cybersecurity AI assistant. Answer simply:\n{message}"
    try:
        return key_manager.call(prompt)
    except Exception as e:
        print(f"Chatbot error: {e}")
        return "Chatbot unavailable due to API quota. Please try later."

def scan_website(url: str):
    if not url.startswith("http"):
        url = "https://" + url
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0"})
    try:
        response = session.get(url, timeout=10, verify=False)
        html = response.text
    except:
        return [Vulnerability(type="Site unreachable", risk="HIGH")], 0

    vulns = []

    # ----- ML DETECTION REMOVED -----

    # HTTPS
    if not url.startswith("https"):
        vulns.append(Vulnerability(type="No HTTPS", risk="HIGH"))

    # Headers
    headers = response.headers
    if "Content-Security-Policy" not in headers:
        vulns.append(Vulnerability(type="Missing CSP", risk="HIGH"))
    if "X-Frame-Options" not in headers:
        vulns.append(Vulnerability(type="Missing X-Frame-Options", risk="MEDIUM"))

    # Forms
    soup = BeautifulSoup(html, "html.parser")
    forms = soup.find_all("form")
    if forms:
        vulns.append(Vulnerability(type=f"{len(forms)} forms found", risk="MEDIUM"))

    # Active SQLi & XSS tests
    for issue in check_sql_injection(url, session):
        vulns.append(Vulnerability(type=issue, risk="HIGH"))
    for issue in check_xss(url, session):
        vulns.append(Vulnerability(type=issue, risk="HIGH"))

    # Ports
    domain = url.replace("https://", "").replace("http://", "").split("/")[0]
    for port in scan_ports(domain):
        vulns.append(Vulnerability(type=f"Open port {port}", risk="MEDIUM"))

    # CMS
    cms = detect_cms(html)
    vulns.append(Vulnerability(type=f"CMS: {cms}", risk="INFO"))

    # Score
    score = 100
    for v in vulns:
        if v.risk == "HIGH":
            score -= 15
        elif v.risk == "MEDIUM":
            score -= 8
    score = max(0, score)

    return vulns, score

# ========== API ENDPOINTS ==========
@app.post("/scan", response_model=ScanResponse)
def scan(data: ScanRequest):
    vulns, score = scan_website(data.url)
    for v in vulns:
        if v.risk in ["HIGH", "MEDIUM"] and v.risk != "INFO":
            attack, impact, fix = get_ai_explanation(v.type)
            v.attack = attack
            v.impact = impact
            v.fix = fix
        else:
            v.attack = "No attack explanation needed."
            v.impact = "Low risk or informational."
            v.fix = "Monitor as usual."
    return ScanResponse(url=data.url, vulnerabilities=vulns, score=score)

@app.post("/chat", response_model=ChatResponse)
def chat(data: ChatRequest):
    return ChatResponse(reply=chat_response(data.message))

@app.get("/")
def home():
    return {
        "message": "AI Cyber Shield Running",
        "features": ["SQLi", "XSS", "CMS", "Ports", "AI Chat"],
        "keys_loaded": len(ALL_API_KEYS)
    }