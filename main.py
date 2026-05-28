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

# ========== FALLBACK EXPLANATIONS FOR COMMON VULNERABILITIES ==========
FALLBACK_EXPLANATIONS = {
    "Missing CSP": {
        "attack": "Attacker can inject malicious scripts (XSS) into your web pages.",
        "impact": "Session hijacking, data theft, website defacement.",
        "fix": "Add a Content-Security-Policy header allowing only trusted sources."
    },
    "Missing X-Frame-Options": {
        "attack": "Attacker can embed your site in an iframe and trick users into clicking.",
        "impact": "Clickjacking attacks, leading to account compromise.",
        "fix": "Add X-Frame-Options header with value DENY or SAMEORIGIN."
    },
    "Missing HSTS": {
        "attack": "Attacker can force users to use insecure HTTP connection.",
        "impact": "Man-in-the-middle attacks, cookie theft.",
        "fix": "Enable HSTS header with max-age and includeSubDomains."
    },
    "No HTTPS": {
        "attack": "Attacker can intercept and read all data sent between user and server.",
        "impact": "Data breach, credential theft, session hijacking.",
        "fix": "Redirect all HTTP traffic to HTTPS and enable HSTS."
    },
    "Open port 80": {
        "attack": "Attacker can access unencrypted web traffic or exploit web server vulnerabilities.",
        "impact": "Information disclosure, website defacement.",
        "fix": "Close port 80 if not needed, or redirect to HTTPS."
    },
    "Open port 443": {
        "attack": "Attacker can probe for vulnerabilities in the HTTPS service.",
        "impact": "Potential server compromise or data leak.",
        "fix": "Keep web server patched and follow security best practices."
    },
    "Open port 22": {
        "attack": "Attacker can attempt brute-force login or exploit SSH vulnerabilities.",
        "impact": "Unauthorized server access, data theft.",
        "fix": "Disable SSH if not required; otherwise use key-based auth."
    },
    "Open port 3306": {
        "attack": "Attacker can attempt to connect directly to the database.",
        "impact": "Data theft, deletion, or ransomware.",
        "fix": "Bind MySQL to localhost only or use firewall rules."
    },
    "SQLi risk": {
        "attack": "Attacker can inject SQL commands into input fields.",
        "impact": "Database compromise, data exfiltration.",
        "fix": "Use parameterized queries or prepared statements."
    },
    "XSS risk": {
        "attack": "Attacker can inject malicious scripts into web pages.",
        "impact": "Session hijacking, redirects, defacement.",
        "fix": "Sanitize user input and use output encoding."
    },
    "forms found": {
        "attack": "Forms can be used to submit data; they may be vulnerable to injection.",
        "impact": "Possible XSS or SQLi if inputs are not sanitized.",
        "fix": "Validate and sanitize all form inputs on server side."
    },
    "CMS: WordPress": {
        "attack": "Outdated plugins or themes can be exploited.",
        "impact": "Site takeover, data breach.",
        "fix": "Keep WordPress core, plugins, and themes updated."
    },
    "CMS: Joomla": {
        "attack": "Known vulnerabilities in extensions or core.",
        "impact": "Defacement, data theft.",
        "fix": "Regularly update Joomla and extensions."
    },
    "CMS: Drupal": {
        "attack": "Unpatched Drupal core vulnerabilities.",
        "impact": "Remote code execution, data loss.",
        "fix": "Apply security updates promptly."
    },
    "CMS: Unknown": {
        "attack": "No specific attack explanation needed.",
        "impact": "Low risk or informational.",
        "fix": "Monitor as usual."
    },
    "Site unreachable": {
        "attack": "Cannot connect to the website.",
        "impact": "Scan failed.",
        "fix": "Check the URL or website availability."
    }
}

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
    # First, check if we have a predefined fallback explanation
    for key, data in FALLBACK_EXPLANATIONS.items():
        if key.lower() in vuln_type.lower():
            return data["attack"], data["impact"], data["fix"]

    # If not found in fallback, try Gemini API (for new/unknown attacks)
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
        print(f"Gemini API failed: {e}. Using ultimate fallback.")
        return ("Security vulnerability detected.",
                "May lead to data theft or system compromise.",
                "Consult security documentation for fixes.")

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