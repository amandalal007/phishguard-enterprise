

import sys, base64, warnings, os, re, math, json, hashlib, ssl, socket, csv
from datetime import datetime, timedelta
from urllib.parse import urlparse
from pathlib import Path

# ── Auto-load .env file ────────────────────────────────────────────────────
def _load_env():
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, val = line.partition("=")
                    key = key.strip()
                    val = val.strip().strip('"').strip("'")
                    if key and key not in os.environ:
                        os.environ[key] = val

_load_env()

# ── Load additional scanners from scanners.py ───────────────────────────────
def _load_scanners():
    import importlib.util as _iu
    _sp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phisheyescanners.py")
    if not os.path.exists(_sp):
        return {}
    _sm = _iu.spec_from_file_location("scanners", _sp)
    _mod = _iu.module_from_spec(_sm)
    _sm.loader.exec_module(_mod)
    return {
        cls: getattr(_mod, cls)
        for cls in dir(_mod)
        if isinstance(getattr(_mod, cls), type) and hasattr(getattr(_mod, cls), 'analyze')
    }

_EXTRA_SCANNERS = _load_scanners()

# ── Persistent app config ──────────────────────────────────────────────────
def _load_config():
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard_config.json")
    defaults = {
        "theme": "dark",
        "webhook_url": "",
        "risk_threshold_high": 70,
        "risk_threshold_medium": 40,
        "scan_timeout": 10,
        "auto_scan_on_enter": True,
        "show_feature_breakdown": True,
    }
    if os.path.exists(cfg_path):
        try:
            with open(cfg_path) as f:
                saved = json.load(f)
            defaults.update(saved)
        except Exception:
            pass
    return defaults


def _save_config(cfg):
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard_config.json")
    try:
        with open(cfg_path, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass


# ── Session persistence (resume state) ─────────────────────────────────────────
SESSION_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".phishguard_session.json")


def _load_session():
    if os.path.exists(SESSION_PATH):
        try:
            with open(SESSION_PATH) as f:
                return json.load(f)
        except Exception:
            pass
    return {"last_url": "", "last_tab": 0, "window_geometry": None}


def _save_session(url="", tab=0, geometry=None):
    try:
        data = {"last_url": url, "last_tab": tab, "window_geometry": geometry}
        with open(SESSION_PATH, "w") as f:
            json.dump(data, f, indent=2)
    except Exception:
        pass


# ── Scheduled Scans persistence ──────────────────────────────────────────────
SCHEDULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard_schedules.json")


def _load_schedules():
    """Load scheduled scan configurations from disk."""
    if os.path.exists(SCHEDULES_PATH):
        try:
            with open(SCHEDULES_PATH) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _save_schedules(schedules):
    """Save scheduled scan configurations to disk."""
    try:
        with open(SCHEDULES_PATH, "w") as f:
            json.dump(schedules, f, indent=2)
    except Exception:
        pass


import requests
import pandas as pd
import numpy as np
from abc import ABC, abstractmethod

from sklearn.ensemble import GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.model_selection import cross_val_score
from sklearn.metrics import classification_report
import joblib

warnings.filterwarnings("ignore")
import pandas as pd
import numpy as np
from abc import ABC, abstractmethod

from sklearn.ensemble import GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.model_selection import cross_val_score
from sklearn.metrics import classification_report
import joblib

warnings.filterwarnings("ignore")

from PyQt6.QtCore import (Qt, QThread, pyqtSignal, QSize, QTimer, QCloseEvent)
from PyQt6.QtGui import (QColor, QPalette, QAction, QKeySequence, QIcon)
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QLabel, QLineEdit, QPushButton, QFrame, QScrollArea,
    QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QProgressBar, QSizePolicy, QGridLayout, QMessageBox, QSplitter,
    QComboBox, QTextEdit, QSpinBox, QCheckBox, QGroupBox, QFormLayout,
    QStackedWidget, QToolButton, QDateTimeEdit, QTreeWidget, QTreeWidgetItem,
    QInputDialog, QStatusBar, QMenuBar, QMenu, QDialog,
    QDialogButtonBox, QProgressDialog, QTimeEdit,
)
from PyQt6.QtGui import QSystemTrayIcon

# ── Scheduler (APScheduler) ────────────────────────────────────────────────
try:
    from apscheduler.schedulers.background import BackgroundScheduler
    from apscheduler.triggers.cron import CronTrigger
    from apscheduler.triggers.interval import IntervalTrigger
    from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
    APSCHEDULER_AVAILABLE = True
except ImportError:
    APSCHEDULER_AVAILABLE = False
    BackgroundScheduler = None
    CronTrigger = None
    IntervalTrigger = None
    SQLAlchemyJobStore = None

import matplotlib
matplotlib.use("QtAgg")
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure


# ─────────────────────────────────────────────────────────────────────────────
# COLOUR / STYLE TOKENS
# ─────────────────────────────────────────────────────────────────────────────
BG        = "#0d0f14"
BG_PANEL  = "#141820"
BG_CARD   = "#1a1f2e"
BG_INPUT  = "#0f1218"
BORDER    = "#252d40"
ACCENT    = "#3d7aed"
RED       = "#f04b4b"
GREEN     = "#00d48a"
YELLOW    = "#f5a623"
TEXT_HI   = "#e8ecf4"
TEXT_MID  = "#8a93a8"
TEXT_DIM  = "#4a5268"
MONO      = "JetBrains Mono, Consolas, monospace"
SANS      = "Inter, Segoe UI, sans-serif"

QSS = f"""
QMainWindow, QWidget {{ background:{BG}; color:{TEXT_HI}; font-family:{SANS}; font-size:13px; }}
QTabWidget::pane  {{ border:1px solid {BORDER}; border-radius:6px; background:{BG_PANEL}; }}
QTabBar::tab      {{ background:{BG_PANEL}; color:{TEXT_MID}; padding:10px 22px;
                     border:1px solid transparent; border-bottom:none; border-radius:4px 4px 0 0;
                     font-weight:500; margin-right:2px; }}
QTabBar::tab:selected {{ background:{BG_CARD}; color:{TEXT_HI}; border-color:{BORDER};
                          border-bottom:2px solid {ACCENT}; }}
QTabBar::tab:hover:!selected {{ background:{BG_CARD}; color:{TEXT_HI}; }}
QLineEdit {{
    background:{BG_INPUT}; color:{TEXT_HI}; border:1px solid {BORDER};
    border-radius:5px; padding:10px 14px; font-family:{MONO}; font-size:13px;
}}
QLineEdit:focus {{ border-color:{ACCENT}; }}
QLineEdit::placeholder {{ color:{TEXT_DIM}; }}
QPushButton {{
    background:{ACCENT}; color:#fff; border:none; border-radius:5px;
    padding:10px 24px; font-weight:600; font-size:13px;
}}
QPushButton:hover  {{ background:#5590f5; }}
QPushButton:pressed {{ background:#2a5ec0; }}
QPushButton#secondary {{
    background:transparent; color:{ACCENT}; border:1px solid {ACCENT};
}}
QPushButton#secondary:hover {{ background:{ACCENT}22; }}
QScrollArea {{ border:none; background:transparent; }}
QScrollBar:vertical {{ background:{BG_PANEL}; width:6px; border-radius:3px; }}
QScrollBar::handle:vertical {{ background:{BORDER}; border-radius:3px; min-height:30px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height:0; }}
QTableWidget {{ background:{BG_CARD}; color:{TEXT_HI}; gridline-color:{BORDER};
                border:1px solid {BORDER}; border-radius:5px; font-size:12px; }}
QTableWidget::item {{ padding:6px 10px; }}
QTableWidget::item:selected {{ background:{ACCENT}33; color:{TEXT_HI}; }}
QHeaderView::section {{ background:{BG_PANEL}; color:{TEXT_MID}; padding:8px 10px;
                         border:none; border-bottom:1px solid {BORDER}; font-weight:600; }}
QTextEdit {{
    background:{BG_INPUT}; color:{TEXT_HI}; border:1px solid {BORDER};
    border-radius:5px; padding:10px; font-family:{MONO}; font-size:12px;
}}
QProgressBar {{ background:{BG_CARD}; border:1px solid {BORDER}; border-radius:3px;
                height:6px; text-align:center; color:transparent; }}
QProgressBar::chunk {{ background:{ACCENT}; border-radius:3px; }}
QFrame[frameShape="4"] {{ color:{BORDER}; }}
QCheckBox {{ color:{TEXT_HI}; font-size:13px; }}
QCheckBox::indicator {{ width:16px; height:16px; border-radius:3px; border:1px solid {BORDER}; }}
QCheckBox::indicator:checked {{ background:{ACCENT}; border-color:{ACCENT}; }}
QGroupBox {{ color:{TEXT_MID}; font-size:12px; font-weight:600; border:1px solid {BORDER};
             border-radius:6px; margin-top:12px; padding-top:16px; }}
QGroupBox::title {{ subcontrol-origin: margin; left:12px; padding:0 6px; }}
"""


# ─────────────────────────────────────────────────────────────────────────────
# SCANNER CLASSES
# ─────────────────────────────────────────────────────────────────────────────
class Scanner(ABC):
    @abstractmethod
    def analyze(self, target: str) -> dict: ...

class _URLFeatureExtractor(BaseEstimator, TransformerMixin):
    SUSPICIOUS_KEYWORDS = [
        "login","signin","verify","update","secure","account","banking","confirm",
        "password","suspend","alert","unlock","paypal","apple","microsoft","netflix",
        "amazon","wellsfargo","chase","citibank","dropbox","icloud","urgent","billing",
        "free","winner","click","here","limited","expire",
    ]
    SUSPICIOUS_TLDS = [
        ".xyz",".top",".club",".work",".buzz",".info",".tk",".ml",".ga",".cf",
        ".gq",".pw",".cc",".online",".site",".tech",".store",".fun",".rest",".loan",".cam",
    ]
    @staticmethod
    def _entropy(s):
        if not s: return 0.0
        freq = {}
        for ch in s: freq[ch] = freq.get(ch,0)+1
        l = len(s)
        return -sum((c/l)*math.log2(c/l) for c in freq.values())

    def _extract(self, url):
        parsed = urlparse(url if "://" in url else "http://"+url)
        domain = parsed.netloc or url
        domain = domain.replace("www.","").split(":")[0]
        path = parsed.path or ""
        query = parsed.query or ""
        full = url.lower()
        return [
            len(url), len(domain), len(path), len(query),
            domain.count("."), sum(c.isdigit() for c in url),
            sum(c in "@!#$%^&*(){}[]|\\<>" for c in url),
            url.count("-"), url.count("%"), url.count("//")-1,
            1 if re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain) else 0,
            1 if "@" in url else 0,
            self._entropy(domain), self._entropy(path) if path else 0.0,
            sum(1 for kw in self.SUSPICIOUS_KEYWORDS if kw in full),
            1 if any(domain.endswith(t) for t in self.SUSPICIOUS_TLDS) else 0,
            1 if "https" in url[:5].lower() else 0,
            len(re.findall(r"\d",domain))/max(len(domain),1),
            1 if len(domain.split("."))>3 else 0,
        ]
    def fit(self,X,y=None): return self
    def transform(self,X): return np.array([self._extract(x) for x in X])

class NLPPhishingScanner(Scanner):
    _pipeline = None
    _MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard_model.joblib")
    FEATURE_NAMES = [
        "url_len","domain_len","path_len","query_len","dot_count","digit_count",
        "special_count","hyphen_count","percent_count","extra_slashes","has_ip",
        "has_at","domain_entropy","path_entropy","keyword_hits","suspicious_tld",
        "uses_https","domain_digit_ratio","excessive_subdomains",
    ]
    def __init__(self):
        if NLPPhishingScanner._pipeline is None:
            NLPPhishingScanner._pipeline = self._load_or_train()
    @staticmethod
    def _training_data():
        safe = [
            "http://google.com","https://github.com/torvalds","https://archlinux.org/download",
            "http://amazon.com/shop","https://youtube.com/watch?v=123","https://wikipedia.org",
            "https://stackoverflow.com/questions","https://reddit.com/r/python",
            "https://docs.python.org/3/library/re.html","https://www.nytimes.com/2024/01/15/technology/ai.html",
            "https://medium.com/@user/my-article-about-ml","https://www.linkedin.com/in/johndoe",
            "https://twitter.com/elonmusk/status/12345","https://www.bbc.com/news/world-europe-67890",
            "https://en.wikipedia.org/wiki/Cybersecurity","https://www.cisa.gov/news-events/cybersecurity-advisories",
            "https://blog.cloudflare.com/ddos-mitigation","https://www.mozilla.org/en-US/firefox/new/",
            "https://www.debian.org/distrib/","https://kernel.org","https://www.gnu.org/software/bash/",
            "https://www.rust-lang.org/learn","https://go.dev/doc/","https://www.typescriptlang.org/docs/",
            "https://react.dev/learn","https://vuejs.org/guide/","https://www.djangoproject.com/start/",
            "https://flask.palletsprojects.com/","https://fastapi.tiangolo.com/",
            "https://pytorch.org/tutorials/","https://www.tensorflow.org/tutorials",
            "https://scikit-learn.org/stable/","https://pandas.pydata.org/docs/",
            "https://numpy.org/doc/stable/","https://matplotlib.org/stable/",
            "https://seaborn.pydata.org/","https://plotly.com/python/",
            "https://www.docker.com/get-started/","https://kubernetes.io/docs/",
            "https://aws.amazon.com/ec2/","https://cloud.google.com/docs",
            "https://azure.microsoft.com/en-us/","https://www.heroku.com/",
            "https://vercel.com/docs","https://www.netlify.com/",
            "https://code.visualstudio.com/docs","https://www.jetbrains.com/pycharm/",
            "https://www.postman.com/","https://insomnia.rest/",
            "https://www.w3schools.com/python/","https://realpython.com/",
            "https://www.geeksforgeeks.org/python-programming-language/",
            "https://www.kaggle.com/datasets","https://huggingface.co/models",
            "https://arxiv.org/abs/2301.00001","https://scholar.google.com/",
            "https://www.researchgate.net/","https://orcid.org/0000-0000-0000",
            "https://www.nature.com/articles/s41586-023-00001",
            "https://science.org/doi/10.1126/science.abc123",
            "https://www.theguardian.com/world/2024","https://www.washingtonpost.com/technology/",
            "https://techcrunch.com/2024/01/","https://www.theverge.com/tech",
            "https://arstechnica.com/gadgets/","https://www.engadget.com/",
            "https://www.xda-developers.com/","https://9to5mac.com/",
            "https://www.androidauthority.com/","https://www.macrumors.com/",
            "https://www.anandtech.com/","https://www.tomshardware.com/",
            "https://www.pcgamer.com/","https://www.ign.com/reviews",
            "https://www.gamespot.com/","https://store.steampowered.com/",
            "https://www.epicgames.com/store/","https://www.gog.com/",
            "https://www.twitch.tv/","https://www.spotify.com/",
            "https://www.netflix.com/browse","https://www.hulu.com/",
            "https://www.primevideo.com/","https://www.disneyplus.com/",
            "https://www.hbomax.com/","https://www.audible.com/",
            "https://www.goodreads.com/","https://www.imdb.com/",
            "https://www.rottentomatoes.com/","https://www.metacritic.com/",
            "https://www.allrecipes.com/","https://www.bonappetit.com/",
            "https://www.seriouseats.com/","https://www.foodnetwork.com/",
            "https://www.nike.com/","https://www.adidas.com/",
            "https://www.apple.com/iphone/","https://www.samsung.com/phones/",
            "https://www.oneplus.com/","https://www.motorola.com/",
            "https://www.tesla.com/","https://www.ford.com/",
            "https://www.toyota.com/","https://www.bmw.com/",
            "https://www.mercedes-benz.com/","https://www.audi.com/",
            "https://www.porsche.com/","https://www.ferrari.com/",
            "https://www.lamborghini.com/","https://www.rolls-roycemotorcars.com/",
            "https://www.bentleymotors.com/","https://www.astonmartin.com/",
            "https://www.mclaren.com/","https://www.bugatti.com/",
            "https://www.koenigsegg.com/","https://www.pagani.com/",
        ]
        phishing = [
            "http://secure-login-paypal-update.com/verify","http://apple-support-icloud-id.net",
            "http://192.168.1.1/login.php","http://netflix-billing-update-now.xyz",
            "http://free-iphone-winner-click-here.biz","http://wellsfargo-urgert-secure.com",
            "http://g00gle-verify-account.tk/login","http://amaz0n-security-alert.ml/signin",
            "http://faceb00k-login-verification.ga/confirm","http://microsoft-365-update.cf/password",
            "http://secure-chase-banking.top/auth","http://citibank-verify-now.work/login",
            "http://paypal-account-limited.xyz/verify","http://apple-id-locked.tk/unlock",
            "http://netflix-payment-failed.club/update","http://amazon-order-problem.biz/resolve",
            "http://dropbox-shared-document.ml/view","http://google-docs-shared.ga/verify",
            "http://microsoft-office-login.cf/auth","http://instagram-verify-account.top/confirm",
            "http://twitter-security-alert.work/verify","http://linkedin-account-restricted.xyz/unlock",
            "http://whatsapp-web-login.tk/scan","http://snapchat-account-locked.ga/verify",
            "http://tiktok-verify-identity.ml/confirm","http://bankofamerica-secure-login.cf/auth",
            "http://wellsfargo-account-verify.top/confirm","http://usps-package-delivery-failed.xyz/track",
            "http://fedex-delivery-issue.biz/resolve","http://dhl-package-hold.ml/confirm",
            "http://irs-tax-refund-now.ga/claim","http://social-security-verify.cf/confirm",
            "http://student-loan-forgiveness.top/apply","http://covid19-relief-fund.xyz/claim",
            "http://crypto-giveaway-free.biz/verify","http://bitcoin-double-now.ml/send",
            "http://ethereum-airdrop-free.ga/claim","http://nft-free-mint.cf/verify",
            "http://meta-mask-wallet-connect.top/auth","http://coinbase-account-verify.xyz/confirm",
            "http://binance-login-secure.biz/auth","http://kraken-account-limited.ml/verify",
            "http://robinhood-stock-free.ga/claim","http://td-ameritrade-verify.cf/confirm",
            "http://etrade-account-locked.top/unlock","http://fidelity-investments-verify.xyz/auth",
            "http://vanguard-account-confirm.biz/verify","http://schwab-login-secure.ml/auth",
            "http://chase-fraud-alert.ga/verify","http://bankofamerica-fraud.cf/confirm",
            "http://wellsfargo-fraud.top/verify","http://citibank-fraud-alert.xyz/confirm",
            "http://capital-one-verify.biz/auth","http://discover-card-verify.ml/confirm",
            "http://american-express-verify.ga/verify","http://mastercard-secure.cf/auth",
            "http://visa-secure-verify.top/confirm","http://paypal-dispute-center.xyz/resolve",
            "http://ebay-account-restricted.biz/verify","http://amazon-seller-central.ml/confirm",
            "http://shopify-account-verify.ga/verify","http://stripe-account-limited.cf/confirm",
            "http://square-verify-account.top/auth","http://venmo-account-verify.xyz/confirm",
            "http://zelle-transfer-failed.biz/resolve","http://cash-app-verify.ml/confirm",
            "http://paypal-merchant-verify.ga/auth","http://skrill-account-limited.cf/verify",
            "http://neteller-verify.top/confirm","http://perfect-money-verify.xyz/auth",
            "http://webmoney-verify.biz/confirm","http://qiwi-account-verify.ml/verify",
            "http://yandex-money-verify.ga/auth","http://payoneer-account.cf/verify",
            "http://wise-transfer-confirm.top/resolve","http://revolut-verify.xyz/confirm",
            "http://n26-account-verify.biz/auth","http://chime-bank-verify.ml/confirm",
            "http://varo-bank-verify.ga/verify","http://ally-bank-verify.cf/confirm",
            "http://capital-one-360.top/verify","http://discover-savings.xyz/confirm",
            "http://marcus-goldman-sachs.biz/verify","http://ally-auto-verify.ml/confirm",
            "http://toyota-financial.ga/verify","http://honda-financial.cf/confirm",
            "http://bmw-financial.top/verify","http://mercedes-financial.xyz/confirm",
            "http://audi-financial.biz/verify","http://ford-credit.ml/confirm",
            "http://gm-financial.ga/verify","http://nissan-financial.cf/confirm",
            "http://hyundai-financial.top/verify","http://kia-financial.xyz/confirm",
            "http://subaru-financial.biz/verify","http://mazda-financial.ml/confirm",
            "http://volkswagen-financial.ga/verify","http://porsche-financial.cf/confirm",
            "http://ferrari-financial.top/verify","http://lamborghini-financial.xyz/confirm",
            "http://mclaren-financial.biz/verify","http://aston-martin-financial.ml/confirm",
            "http://bentley-financial.ga/verify","http://rolls-royce-financial.cf/confirm",
            "http://bugatti-financial.top/verify","http://koenigsegg-financial.xyz/confirm",
            "http://pagani-financial.biz/verify",
        ]
        urls = safe + phishing
        labels = [0]*len(safe) + [1]*len(phishing)
        return urls, labels

    def _load_or_train(self):
        if os.path.exists(self._MODEL_PATH):
            pipeline = joblib.load(self._MODEL_PATH)
            test = pipeline.predict_proba(["https://google.com"])[0]
            if len(test) == 2:
                return pipeline
        pipeline = self._train()
        joblib.dump(pipeline, self._MODEL_PATH)
        return pipeline

    def _train(self):
        urls, labels = self._training_data()
        fu = FeatureUnion([
            ("handcrafted", _URLFeatureExtractor()),
            ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5), max_features=5000)),
        ])
        pipeline = Pipeline([
            ("features", fu),
            ("clf", GradientBoostingClassifier(
                n_estimators=200, max_depth=5, learning_rate=0.1,
                subsample=0.8, min_samples_split=5, min_samples_leaf=3, random_state=42,
            )),
        ])
        pipeline.fit(urls, labels)
        scores = cross_val_score(pipeline, urls, labels, cv=5, scoring="f1")
        print(f"[PhishGuard] 5-fold CV F1: {scores.mean():.3f} (+/- {scores.std():.3f})")
        return pipeline

    def analyze(self, target_url):
        pred = self._pipeline.predict([target_url])[0]
        proba = self._pipeline.predict_proba([target_url])[0]
        return {"is_phishing": bool(pred==1), "confidence": round(proba[1]*100 if pred==1 else proba[0]*100, 1)}

    def analyze_bulk(self, urls):
        preds = self._pipeline.predict(urls)
        probas = self._pipeline.predict_proba(urls)
        return [{"is_phishing": bool(p==1), "confidence": round(pr[1]*100 if p==1 else pr[0]*100, 1)} for p,pr in zip(preds,probas)]

    def explain(self, target_url):
        extractor = _URLFeatureExtractor()
        features = extractor._extract(target_url)
        triggered = []
        thresholds = [
            (0,50,"very long URL (>50 chars)"),(1,35,"very long domain (>35 chars)"),
            (2,40,"very long path (>40 chars)"),(3,20,"very long query string (>20 chars)"),
            (4,3,"many subdomains (>3 dots)"),(5,10,"high digit count in URL (>10)"),
            (6,5,"many special characters (>5)"),(7,3,"many hyphens in URL (>3)"),
            (8,2,"multiple percent-encoded chars (>2)"),(9,0,"URL contains extra redirects"),
            (10,0,"domain is an IP address"),(11,0,"URL contains @ symbol"),
            (12,3.5,"high domain entropy (randomized)"),(13,3.5,"high path entropy (randomized)"),
            (14,2,"multiple suspicious keywords (>2)"),(15,0,"uses suspicious TLD"),
            (16,0,"does NOT use HTTPS"),(17,0.4,"high digit ratio in domain (>40%)"),
            (18,0,"excessive subdomains (>3 levels)"),
        ]
        for idx, threshold, desc in thresholds:
            val = features[idx]
            if idx in (9,10,11,15,16,18):
                if val: triggered.append(f"⚠ {desc}")
            elif val > threshold:
                triggered.append(f"⚠ {desc} (value: {val:.1f})" if isinstance(val,float) else f"⚠ {desc} (value: {val})")
        return triggered

class VirusTotalScanner(Scanner):
    def __init__(self, api_key=""):
        self.__api_key = api_key
        self.__cache = {}
    def analyze(self, target_url):
        if not self.__api_key: return {"error":"No API key provided."}
        url = target_url if "://" in target_url else "http://"+target_url
        domain = urlparse(url).netloc or url
        domain = domain.replace("www.","").split(":")[0]
        cache_key = domain.lower()
        if cache_key in self.__cache:
            return {**self.__cache[cache_key], "cached": True}
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        try:
            res = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                               headers={"x-apikey":self.__api_key}, timeout=10)
            if res.status_code == 200:
                result = {"stats": res.json()["data"]["attributes"]["last_analysis_stats"],"error":None}
            elif res.status_code == 404: result = {"error":"Brand-new URL — no prior scans."}
            elif res.status_code == 401: result = {"error":"Invalid API key."}
            elif res.status_code == 429: result = {"error":"Rate limit hit. Wait 60s."}
            else: result = {"error":f"VT error {res.status_code}"}
        except Exception as e: result = {"error":f"Connection failed: {e}"}
        if result.get("stats"): self.__cache[cache_key] = result
        return result

class DomainScanner(Scanner):
    def analyze(self, target_url):
        try:
            url = target_url if "://" in target_url else "http://"+target_url
            parsed = urlparse(url)
            domain = parsed.netloc or target_url
            domain = domain.replace("www.","").split("/")[0].split(":")[0]
            res = requests.get(f"https://rdap.org/domain/{domain}", timeout=8)
            if res.status_code == 200:
                for evt in res.json().get("events",[]):
                    if evt.get("eventAction") == "registration":
                        date_str = evt["eventDate"].split("T")[0]
                        created = datetime.strptime(date_str, "%Y-%m-%d")
                        age = (datetime.now()-created).days
                        return {"age_days":age,"suspicious":age<30,"error":None}
                return {"error":"Creation date hidden by registrar."}
            return {"error":f"RDAP lookup failed (HTTP {res.status_code})."}
        except requests.exceptions.Timeout: return {"error":"Domain registry timed out."}
        except Exception as e: return {"error":str(e)}


# ─────────────────────────────────────────────────────────────────────────────
# WORKER THREAD
# ─────────────────────────────────────────────────────────────────────────────
class AnalysisWorker(QThread):
    finished = pyqtSignal(dict)
    bulk_finished = pyqtSignal(object)
    scanner_done = pyqtSignal(str, dict)  # scanner_name, result — for live updates

    def __init__(self, nlp, vt, domain, url=None, df=None, **extra_scanners):
        super().__init__()
        self.nlp = nlp; self.vt = vt; self.domain = domain
        self.url = url; self.df = df
        for k,v in extra_scanners.items(): setattr(self,k,v)

    def run(self):
        if self.url:
            result = {
                "ml": self.nlp.analyze(self.url),
                "vt": self.vt.analyze(self.url),
                "dom": self.domain.analyze(self.url),
            }
            for name in ("ssl","dns","redirect","urlhaus","abuseipdb","hash","whois","page"):
                scanner = getattr(self, f"{name}_scanner", None)
                if scanner is not None:
                    try:
                        r = scanner.analyze(self.url)
                        result[name] = r
                        self.scanner_done.emit(name, r)
                    except Exception as e:
                        result[name] = {"error": str(e)}
                        self.scanner_done.emit(name, {"error": str(e)})
            # CLI scanners (run silently, stored under their own keys)
            for name in ("deepwhois","advdns","sslchain","port","tracer","secheaders","shodan","sqli"):
                scanner = getattr(self, f"{name}_scanner", None)
                if scanner is not None:
                    try:
                        r = scanner.analyze(self.url)
                        result[name] = r
                    except Exception as e:
                        result[name] = {"error": str(e)}
            self.finished.emit(result)
        elif self.df is not None:
            df = self.df.copy()
            url_list = df["url"].tolist()
            bulk = self.nlp.analyze_bulk(url_list)
            df["ML Prediction"] = ["Phishing" if r["is_phishing"] else "Safe" for r in bulk]
            df["Confidence (%)"] = [r["confidence"] for r in bulk]
            self.bulk_finished.emit(df)


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def _card(parent=None):
    f = QFrame(parent)
    f.setStyleSheet(f"QFrame {{ background:{BG_CARD}; border:1px solid {BORDER}; border-radius:8px; }}")
    return f

def _label(text="", size=13, color=TEXT_HI, bold=False, mono=False, parent=None):
    lbl = QLabel(text, parent)
    ff = MONO if mono else SANS
    w = "600" if bold else "400"
    lbl.setStyleSheet(f"color:{color}; font-size:{size}px; font-weight:{w}; font-family:{ff}; background:transparent; border:none;")
    lbl.setWordWrap(True)
    return lbl

def _divider():
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setFixedHeight(1)
    line.setStyleSheet(f"background:{BORDER}; border:none;")
    return line

class StatusCard(QFrame):
    STATUS_COLORS = {
        "danger":(RED,"#f04b4b22"),"success":(GREEN,"#00d48a22"),
        "warning":(YELLOW,"#f5a62322"),"info":(ACCENT,"#3d7aed22"),
        "neutral":(TEXT_MID,f"{BG_CARD}"),
    }
    def __init__(self, title="", parent=None):
        super().__init__(parent)
        self.setMinimumHeight(100)
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(14,12,14,12)
        self._layout.setSpacing(4)
        self._title = _label(title, size=10, color=TEXT_MID, bold=True)
        self._layout.addWidget(self._title)
        self._icon_row = QHBoxLayout()
        self._icon_lbl = _label("", size=20)
        self._headline = _label("—", size=14, bold=True)
        self._icon_row.addWidget(self._icon_lbl)
        self._icon_row.addWidget(self._headline)
        self._icon_row.addStretch()
        self._layout.addLayout(self._icon_row)
        self._body = _label("", size=11, color=TEXT_MID)
        self._layout.addWidget(self._body)
        self._layout.addStretch()
        self.set_status("neutral","","Awaiting scan…","")
    def set_status(self, status, icon, headline, body):
        accent, bg = self.STATUS_COLORS.get(status, self.STATUS_COLORS["neutral"])
        self.setStyleSheet(f"QFrame {{ background:{bg}; border:1px solid {accent}44; border-radius:8px; }}")
        self._icon_lbl.setText(icon)
        self._headline.setText(headline)
        self._headline.setStyleSheet(f"color:{accent}; font-size:14px; font-weight:700; background:transparent; border:none; font-family:{SANS};")
        self._body.setText(body)


# ─────────────────────────────────────────────────────────────────────────────
# COLLAPSIBLE SECTION WIDGET
# ─────────────────────────────────────────────────────────────────────────────
class CollapsibleSection(QWidget):
    """A collapsible section with a header button and content area."""
    def __init__(self, title, icon="", parent=None):
        super().__init__(parent)
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0,0,0,0)
        self._layout.setSpacing(0)

        self._header = QPushButton(f"  {icon}  {title}")
        self._header.setMinimumHeight(36)
        self._header.setStyleSheet(
            f"QPushButton {{ background:{BG_PANEL}; color:{TEXT_MID}; border:1px solid {BORDER}; "
            f"border-radius:6px; text-align:left; padding:6px 12px; font-size:12px; font-weight:600; }}"
            f"QPushButton:hover {{ background:{BG_CARD}; color:{TEXT_HI}; }}"
        )
        self._header.clicked.connect(self._toggle)
        self._layout.addWidget(self._header)

        self._content = QWidget()
        self._content_layout = QVBoxLayout(self._content)
        self._content_layout.setContentsMargins(8,4,8,4)
        self._content_layout.setSpacing(4)
        self._content.setStyleSheet(f"background:{BG_CARD}; border:1px solid {BORDER}; border-top:none; border-radius:0 0 6px 6px;")
        self._layout.addWidget(self._content)
        self._expanded = True

    def _toggle(self):
        self._expanded = not self._expanded
        self._content.setVisible(self._expanded)
        self._header.setStyleSheet(
            f"QPushButton {{ background:{BG_PANEL}; color:{TEXT_MID}; border:1px solid {BORDER}; "
            f"border-radius:{'6px 6px 0 0' if self._expanded else '6px'}; "
            f"text-align:left; padding:6px 12px; font-size:12px; font-weight:600; }}"
            f"QPushButton:hover {{ background:{BG_CARD}; color:{TEXT_HI}; }}"
        )

    def add_widget(self, widget):
        self._content_layout.addWidget(widget)

    def add_layout(self, layout):
        self._content_layout.addLayout(layout)

    def set_content_widget(self, widget):
        # Replace content entirely
        while self._content_layout.count():
            item = self._content_layout.takeAt(0)
            if item.widget(): item.widget().deleteLater()
        self._content_layout.addWidget(widget)


# ─────────────────────────────────────────────────────────────────────────────
# TAB 1 — SCAN (Unified: one input, all scanners, one dashboard)
# ─────────────────────────────────────────────────────────────────────────────
class ScanTab(QWidget):
    def __init__(self, nlp, vt, domain, **extra_scanners):
        super().__init__()
        self.nlp = nlp; self.vt = vt; self.domain = domain
        self.worker = None
        for k,v in extra_scanners.items(): setattr(self,k,v)
        self._sections = {}  # name -> CollapsibleSection
        self._scan_result = None
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20,20,20,20)
        root.setSpacing(12)

        # ── Input row ───────────────────────────────────────────────────────
        inp_row = QHBoxLayout()
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("Enter URL, IP, domain, or email to analyze…")
        self.url_input.setMinimumHeight(44)
        self.url_input.returnPressed.connect(self._run)
        self.btn = QPushButton("  🔍  Scan")
        self.btn.setMinimumHeight(44)
        self.btn.setFixedWidth(120)
        self.btn.clicked.connect(self._run)
        inp_row.addWidget(self.url_input)
        inp_row.addWidget(self.btn)
        root.addLayout(inp_row)

        # ── Progress ────────────────────────────────────────────────────────
        self.progress = QProgressBar()
        self.progress.setRange(0,0)
        self.progress.setFixedHeight(4)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        # ── Risk score banner ───────────────────────────────────────────────
        self.risk_banner = QFrame()
        self.risk_banner.setFixedHeight(48)
        self.risk_banner.setStyleSheet(f"QFrame {{ background:{BG_CARD}; border:1px solid {BORDER}; border-radius:8px; }}")
        rb = QHBoxLayout(self.risk_banner)
        rb.setContentsMargins(16,0,16,0)
        self.risk_label = _label("No scan yet", size=14, bold=True)
        rb.addWidget(self.risk_label)
        rb.addStretch()
        self.risk_score_lbl = _label("", size=24, bold=True, mono=True)
        rb.addWidget(self.risk_score_lbl)
        self.risk_banner.setVisible(False)
        root.addWidget(self.risk_banner)

        # ── Results scroll area ─────────────────────────────────────────────
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.results_container = QWidget()
        self.results_layout = QVBoxLayout(self.results_container)
        self.results_layout.setContentsMargins(0,0,0,0)
        self.results_layout.setSpacing(8)
        self.results_layout.addStretch()
        scroll.setWidget(self.results_container)
        root.addWidget(scroll)

        # ── Export buttons ──────────────────────────────────────────────────
        export_row = QHBoxLayout()
        self.export_json_btn = QPushButton("  📋  Copy JSON")
        self.export_json_btn.setObjectName("secondary")
        self.export_json_btn.setMinimumHeight(36)
        self.export_json_btn.clicked.connect(self._copy_json)
        self.export_csv_btn = QPushButton("  📥  Export CSV")
        self.export_csv_btn.setObjectName("secondary")
        self.export_csv_btn.setMinimumHeight(36)
        self.export_csv_btn.clicked.connect(self._export_csv)
        self.export_ioc_btn = QPushButton("  🔗  Copy IOCs")
        self.export_ioc_btn.setObjectName("secondary")
        self.export_ioc_btn.setMinimumHeight(36)
        self.export_ioc_btn.clicked.connect(self._copy_iocs)
        export_row.addWidget(self.export_json_btn)
        export_row.addWidget(self.export_csv_btn)
        export_row.addWidget(self.export_ioc_btn)
        export_row.addStretch()
        root.addLayout(export_row)

    def _run(self):
        url = self.url_input.text().strip()
        if not url: return
        if not url.startswith(("http://","https://")) and not re.match(r"^\d",url) and "@" not in url:
            url = "http://"+url
        self._current_url = url
        self.btn.setEnabled(False)
        self.progress.setVisible(True)
        self.risk_banner.setVisible(False)

        # Clear previous results
        while self.results_layout.count():
            item = self.results_layout.takeAt(0)
            if item.widget(): item.widget().deleteLater()
        self.results_layout.addStretch()
        self._sections.clear()

        scanner_kwargs = {}
        for name in ("ssl_scanner","dns_scanner","redirect_scanner","urlhaus_scanner",
                     "abuseipdb_scanner","hash_scanner","whois_scanner","page_scanner",
                     "deepwhois_scanner","advdns_scanner","sslchain_scanner","port_scanner",
                     "tracer_scanner","secheaders_scanner","shodan_scanner","sqli_scanner"):
            s = getattr(self, name, None)
            if s: scanner_kwargs[name.replace("_scanner","")] = s

        self.worker = AnalysisWorker(self.nlp, self.vt, self.domain, url=url, **scanner_kwargs)
        self.worker.scanner_done.connect(self._on_scanner_update)
        self.worker.finished.connect(self._on_result)
        self.worker.start()

    def _on_scanner_update(self, name, result):
        """Live update as each scanner finishes."""
        if name in self._sections:
            section = self._sections[name]
            widget = self._build_section_content(name, result)
            section.set_content_widget(widget)

    def _on_result(self, result):
        self._scan_result = result
        self.progress.setVisible(False)
        self.btn.setEnabled(True)

        # Clear and rebuild all sections
        while self.results_layout.count():
            item = self.results_layout.takeAt(0)
            if item.widget(): item.widget().deleteLater()
        self._sections.clear()

        # Build sections in order
        sections_order = [
            ("ml","🤖","ML Engine"),
            ("dom","🕵️","Domain Intelligence"),
            ("vt","🚨","VirusTotal"),
            ("ssl","🔒","SSL/TLS Certificate"),
            ("dns","🌐","DNS Records"),
            ("redirect","🔄","Redirect Chain"),
            ("whois","📋","WHOIS"),
            ("page","📄","Page Content"),
            ("urlhaus","🦠","URLhaus"),
            ("abuseipdb","🛡️","AbuseIPDB"),
            ("hash","#️⃣","Hash Lookup"),
            ("deepwhois","📜","Deep WHOIS"),
            ("advdns","🔬","Advanced DNS"),
            ("sslchain","⛓️","SSL Chain"),
            ("port","🚪","Port Scan"),
            ("tracer","🌍","Network Tracer"),
            ("secheaders","🛡️","Security Headers"),
            ("shodan","🔎","Shodan"),
            ("sqli","💉","SQLi Scan"),
        ]
        for key, icon, title in sections_order:
            if key in result:
                section = CollapsibleSection(title, icon)
                widget = self._build_section_content(key, result[key])
                section.set_content_widget(widget)
                self._sections[key] = section
                self.results_layout.addWidget(section)

        self.results_layout.addStretch()

        # Risk score
        risk = self._calc_risk(result)
        if risk >= 70:
            self.risk_banner.setStyleSheet(f"QFrame {{ background:{RED}22; border:1px solid {RED}; border-radius:8px; }}")
            self.risk_label.setText("🔴  HIGH RISK")
            self.risk_label.setStyleSheet(f"color:{RED}; font-size:14px; font-weight:700;")
        elif risk >= 40:
            self.risk_banner.setStyleSheet(f"QFrame {{ background:{YELLOW}22; border:1px solid {YELLOW}; border-radius:8px; }}")
            self.risk_label.setText("🟡  MEDIUM RISK")
            self.risk_label.setStyleSheet(f"color:{YELLOW}; font-size:14px; font-weight:700;")
        else:
            self.risk_banner.setStyleSheet(f"QFrame {{ background:{GREEN}22; border:1px solid {GREEN}; border-radius:8px; }}")
            self.risk_label.setText("🟢  LOW RISK")
            self.risk_label.setStyleSheet(f"color:{GREEN}; font-size:14px; font-weight:700;")
        self.risk_score_lbl.setText(f"{risk}/100")
        self.risk_banner.setVisible(True)

        # Log to history
        try:
            from history_log import log_scan
        except ImportError:
            log_scan = None
        if log_scan:
            ml = result.get("ml",{})
            dom = result.get("dom",{})
            vt = result.get("vt",{})
            log_scan(
                url=self._current_url,
                ml_result="Phishing" if ml.get("is_phishing") else "Safe",
                ml_confidence=ml.get("confidence"),
                domain_age=dom.get("age_days"),
                domain_suspicious=dom.get("suspicious"),
                vt_malicious=vt.get("stats",{}).get("malicious",0) if vt.get("stats") else None,
                vt_error=vt.get("error"),
            )

    def _calc_risk(self, result):
        score = 0
        ml = result.get("ml",{})
        if ml.get("is_phishing"): score += int(ml.get("confidence",0)*0.35)
        dom = result.get("dom",{})
        if dom.get("suspicious"): score += 15
        vt = result.get("vt",{})
        if vt.get("stats"): score += min(vt["stats"].get("malicious",0)*3, 15)
        ssl = result.get("ssl",{})
        if ssl.get("is_expired") or ssl.get("is_self_signed"): score += 10
        page = result.get("page",{})
        score += min(len(page.get("indicators",[]))*3, 15)
        whois = result.get("whois",{})
        if whois.get("age_days") is not None and whois["age_days"]<30: score += 10
        # CLI scanner signals
        sslchain = result.get("sslchain",{})
        if sslchain.get("weak_tls"): score += 8
        secheaders = result.get("secheaders",{})
        missing_hdrs = len(secheaders.get("missing",[]))
        if missing_hdrs > 5: score += 5
        shodan = result.get("shodan",{})
        if shodan.get("total_vulns",0) > 0: score += min(shodan["total_vulns"]*2, 10)
        sqli = result.get("sqli",{})
        if sqli.get("risk") == "high": score += 15
        port = result.get("port",{})
        unusual_ports = [p for p in port.get("open_ports",[]) if p["port"] not in (22,80,443,8080,8443)]
        if len(unusual_ports) > 3: score += 5
        return min(score, 100)

    def _build_section_content(self, key, data):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(8,6,8,6)
        l.setSpacing(2)

        if key == "ml":
            is_phish = data.get("is_phishing", False)
            conf = data.get("confidence", 0)
            l.addWidget(_label(f"Result: {'PHISHING' if is_phish else 'SAFE'}", size=13, color=RED if is_phish else GREEN, bold=True))
            l.addWidget(_label(f"Confidence: {conf}%", size=12, color=TEXT_MID))
        elif key == "dom":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Age: {data.get('age_days','N/A')} days", size=12))
                l.addWidget(_label(f"Suspicious: {'Yes' if data.get('suspicious') else 'No'}", size=12, color=RED if data.get('suspicious') else GREEN))
        elif key == "vt":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                s = data.get("stats",{})
                l.addWidget(_label(f"Malicious: {s.get('malicious',0)}", size=12, color=RED))
                l.addWidget(_label(f"Harmless: {s.get('harmless',0)}", size=12, color=GREEN))
                l.addWidget(_label(f"Suspicious: {s.get('suspicious',0)}", size=12, color=YELLOW))
                if data.get("cached"): l.addWidget(_label("(cached)", size=10, color=TEXT_DIM))
        elif key == "ssl":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                for k2 in ["subject","issuer","issued","expires","days_left","serial"]:
                    l.addWidget(_label(f"{k2.title()}: {data.get(k2,'N/A')}", size=11))
                l.addWidget(_label(f"Expired: {'Yes ⚠' if data.get('is_expired') else 'No ✅'}", size=11, color=RED if data.get('is_expired') else GREEN))
                l.addWidget(_label(f"Self-Signed: {'Yes ⚠' if data.get('is_self_signed') else 'No ✅'}", size=11, color=RED if data.get('is_self_signed') else GREEN))
        elif key == "dns":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Domain: {data.get('domain','N/A')}", size=11))
                l.addWidget(_label(f"IP: {data.get('ip','N/A')}", size=11))
                for rtype, vals in data.get("records",{}).items():
                    if vals:
                        l.addWidget(_label(f"[{rtype}] {', '.join(vals[:3])}", size=10, color=TEXT_MID))
        elif key == "redirect":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Hops: {data.get('hop_count',0)}", size=12))
                l.addWidget(_label(f"Domain Changed: {'Yes ⚠' if data.get('domain_changed') else 'No ✅'}", size=12))
                chain = data.get("chain",[])
                for i, u in enumerate(chain):
                    l.addWidget(_label(f"  {i}: {u[:80]}", size=10, color=TEXT_MID, mono=True))
        elif key == "whois":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                for k2 in ["domain","registrar","registered","expires","age_days"]:
                    l.addWidget(_label(f"{k2.title()}: {data.get(k2,'N/A')}", size=11))
        elif key == "page":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Status: {data.get('status_code','N/A')}  Server: {data.get('server','N/A')}", size=11))
                indicators = data.get("indicators",[])
                if indicators:
                    l.addWidget(_label(f"Risk Indicators ({len(indicators)}):", size=11, color=YELLOW, bold=True))
                    for ind in indicators:
                        l.addWidget(_label(f"  {ind}", size=10, color=YELLOW))
                else:
                    l.addWidget(_label("✅ No suspicious indicators", size=11, color=GREEN))
        elif key == "urlhaus":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"URL Listed: {'Yes ⚠' if data.get('url_listed') else 'No ✅'}", size=12, color=RED if data.get('url_listed') else GREEN))
                l.addWidget(_label(f"Domain Listed: {'Yes ⚠' if data.get('domain_listed') else 'No ✅'}", size=12, color=RED if data.get('domain_listed') else GREEN))
                if data.get("url_threat"): l.addWidget(_label(f"Threat: {data['url_threat']}", size=11))
                if data.get("url_tags"): l.addWidget(_label(f"Tags: {', '.join(data['url_tags'])}", size=11))
        elif key == "abuseipdb":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                conf = data.get("abuse_confidence",0)
                l.addWidget(_label(f"IP: {data.get('ip','N/A')}", size=11))
                l.addWidget(_label(f"Abuse Confidence: {conf}%", size=12, color=RED if conf>50 else YELLOW if conf>20 else GREEN, bold=True))
                l.addWidget(_label(f"Country: {data.get('country','N/A')}  ISP: {data.get('isp','N/A')}", size=11))
                l.addWidget(_label(f"Reports: {data.get('total_reports',0)}", size=11))
        elif key == "hash":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                hashes = data.get("hashes",{})
                for algo, val in hashes.items():
                    l.addWidget(_label(f"{algo.upper()}: {val}", size=10, mono=True))
                if data.get("found"):
                    l.addWidget(_label(f"Malicious: {data.get('malicious',0)}  Suspicious: {data.get('suspicious',0)}", size=11, color=RED))
                else:
                    l.addWidget(_label("Not found in VirusTotal", size=11, color=TEXT_MID))
        elif key == "deepwhois":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                for k2 in ["source", "registrar", "creation_date", "age_days", "dnssec"]:
                    if data.get(k2) is not None and data.get(k2) != "N/A":
                        l.addWidget(_label(f"{k2.replace('_',' ').title()}: {data[k2]}", size=11))
        elif key == "advdns":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                for rtype, vals in data.get("records", {}).items():
                    if vals:
                        l.addWidget(_label(f"[{rtype}] {', '.join(str(v) for v in vals[:3])}", size=10, mono=True))
                l.addWidget(_label(f"DNSSEC: {'Yes' if data.get('dnssec') else 'No'}", size=11))
        elif key == "sslchain":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Chain: {len(data.get('cert_chain',[]))} certs", size=11))
                if data.get("tls_version"):
                    color = RED if data.get("weak_tls") else GREEN
                    l.addWidget(_label(f"TLS: {data['tls_version']}" + (" ⚠ WEAK" if data.get('weak_tls') else " ✅"), size=12, color=color, bold=True))
        elif key == "port":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Open ports: {data.get('total_open',0)}", size=12, bold=True))
                for entry in data.get("open_ports", [])[:10]:
                    l.addWidget(_label(f"  {entry['port']}/{entry['protocol']}  {entry['service']}", size=10, mono=True))
        elif key == "tracer":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Hops: {data.get('hop_count',0)}", size=12, bold=True))
                for hop in data.get("hops", [])[:8]:
                    l.addWidget(_label(f"  {hop}", size=9, mono=True, color=TEXT_MID))
        elif key == "secheaders":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                score = data.get("score", 0)
                color = GREEN if score >= 75 else YELLOW if score >= 50 else RED
                l.addWidget(_label(f"Headers Score: {score}/100", size=13, color=color, bold=True))
                l.addWidget(_label(f"Present: {len(data.get('present',[]))}  Missing: {len(data.get('missing',[]))}", size=11))
        elif key == "shodan":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                l.addWidget(_label(f"Org: {data.get('org','N/A')}  Vulns: {data.get('total_vulns',0)}", size=11))
                if data.get("ports"):
                    l.addWidget(_label(f"Ports: {', '.join(data['ports'][:10])}", size=10, mono=True))
        elif key == "sqli":
            if data.get("error"):
                l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))
            else:
                risk = data.get("risk", "unknown")
                color = RED if risk == "high" else GREEN
                l.addWidget(_label(f"SQLi Risk: {risk.upper()}", size=13, color=color, bold=True))
                if data.get("finding"):
                    l.addWidget(_label(data["finding"], size=11))

        l.addStretch()
        return w

    def _copy_json(self):
        if not self._scan_result: return
        try:
            QApplication.clipboard().setText(json.dumps(self._scan_result, indent=2, default=str))
        except Exception: pass

    def _export_csv(self):
        if not self._scan_result: return
        path, _ = QFileDialog.getSaveFileName(self,"Export Results","phishguard_results.csv","CSV (*.csv)")
        if not path: return
        try:
            rows = [["Scanner","Key","Value"]]
            for scanner, data in self._scan_result.items():
                if isinstance(data, dict):
                    for k,v in data.items():
                        rows.append([scanner, k, str(v)])
            with open(path,"w",newline="") as f:
                csv.writer(f).writerows(rows)
            QMessageBox.information(self,"Export",f"Exported to:\n{path}")
        except Exception as e:
            QMessageBox.critical(self,"Error",str(e))

    def _copy_iocs(self):
        if not self._scan_result: return
        iocs = set()
        url = self._current_url or ""
        parsed = urlparse(url if "://" in url else "http://"+url)
        if parsed.netloc: iocs.add(parsed.netloc)
        # Extract IPs
        for text in [url, str(self._scan_result)]:
            for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
                iocs.add(ip)
        # Extract hashes
        for h in re.findall(r"\b[a-fA-F0-9]{32,64}\b", str(self._scan_result)):
            iocs.add(h)
        # Extract domains from DNS
        dns = self._scan_result.get("dns",{})
        for vals in dns.get("records",{}).values():
            for v in vals:
                if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v):
                    iocs.add(v)
        if iocs:
            QApplication.clipboard().setText("\n".join(sorted(iocs)))
        else:
            QMessageBox.information(self,"IOCs","No IOCs extracted.")


# ─────────────────────────────────────────────────────────────────────────────
# TAB 2 — RECON (CLI Scanners)
# ─────────────────────────────────────────────────────────────────────────────
class ReconTab(QWidget):
    """Dedicated tab for CLI/wrapper scanner results with live execution."""

    def __init__(self, deepwhois, advdns, sslchain, port, tracer, secheaders, shodan, sqli):
        super().__init__()
        self._scanners = {
            "deepwhois": ("📜", "Deep WHOIS", deepwhois),
            "advdns": ("🔬", "Advanced DNS", advdns),
            "sslchain": ("⛓️", "SSL Chain (openssl)", sslchain),
            "port": ("🚪", "Port Scan (nmap)", port),
            "tracer": ("🌍", "Network Tracer (mtr)", tracer),
            "secheaders": ("🛡️", "Security Headers (curl)", secheaders),
            "shodan": ("🔎", "Shodan Intel", shodan),
            "sqli": ("💉", "SQLi Scan (sqlmap)", sqli),
        }
        self._results = {}
        self._workers = {}
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(10)

        # Top controls
        ctrl = QHBoxLayout()
        ctrl.addWidget(_label("Target:", size=12, bold=True))
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("e.g. https://example.com")
        self.url_input.setMinimumHeight(38)
        self.url_input.setStyleSheet(
            f"background:{BG_INPUT}; color:{TEXT_HI}; border:1px solid {BORDER}; "
            f"border-radius:6px; padding:0 12px; font-size:13px;"
        )
        ctrl.addWidget(self.url_input, 1)

        self.btn = QPushButton("   Run All Recon")
        self.btn.setMinimumHeight(38)
        self.btn.clicked.connect(self._run_all)
        ctrl.addWidget(self.btn)

        self.stop_btn = QPushButton("  Stop")
        self.stop_btn.setObjectName("secondary")
        self.stop_btn.setMinimumHeight(38)
        self.stop_btn.clicked.connect(self._stop_all)
        self.stop_btn.setEnabled(False)
        ctrl.addWidget(self.stop_btn)
        root.addLayout(ctrl)

        # Progress
        self.status_lbl = _label("Enter a target and click Run", size=11, color=TEXT_MID)
        root.addWidget(self.status_lbl)

        # Individual scanner buttons row
        btn_row = QHBoxLayout()
        btn_row.setSpacing(4)
        self._indiv_buttons = {}
        for key, (icon, label, _) in self._scanners.items():
            b = QPushButton(f"  {icon}  {label}")
            b.setObjectName("secondary")
            b.setMinimumHeight(30)
            b.clicked.connect(lambda checked, k=key: self._run_one(k))
            btn_row.addWidget(b)
            self._indiv_buttons[key] = b
        btn_row.addStretch()
        root.addLayout(btn_row)

        # Scrollable results area
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(f"QScrollArea {{ border:none; background:transparent; }}")
        self._scroll_widget = QWidget()
        self._results_layout = QVBoxLayout(self._scroll_widget)
        self._results_layout.setContentsMargins(0, 0, 0, 0)
        self._results_layout.setSpacing(6)
        self._results_layout.addStretch()
        scroll.setWidget(self._scroll_widget)
        root.addWidget(scroll)
        self._sections = {}
        self._scroll = scroll

    def _add_result_section(self, name, icon, title):
        """Add or get a collapsible section for a scanner result."""
        if name not in self._sections:
            section = CollapsibleSection(title, icon)
            section.set_content_widget(_label("Running...", size=11, color=TEXT_DIM))
            # Insert before stretch
            self._results_layout.insertWidget(self._results_layout.count() - 1, section)
            self._sections[name] = section
        return self._sections[name]

    def _run_all(self):
        target = self.url_input.text().strip()
        if not target:
            return
        if not target.startswith(("http://", "https://")):
            target = "http://" + target
        self._target = target

        # Clear previous
        while self._results_layout.count():
            item = self._results_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self._results_layout.addStretch()
        self._sections.clear()

        self.btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_lbl.setText(f"Scanning: {target} ...")

        # Run all scanners concurrently
        self._workers.clear()
        for key, (icon, label, scanner) in self._scanners.items():
            self._add_result_section(key, icon, label)
            w = _ReconWorker(scanner, target)
            w.done.connect(lambda r, k=key: self._on_result(k, r))
            w.start()
            self._workers[key] = w

        # Watchdog: check when all done
        self._check_timer = QTimer()
        self._check_timer.timeout.connect(self._check_done)
        self._check_timer.start(500)

    def _run_one(self, key):
        target = self.url_input.text().strip()
        if not target:
            return
        if not target.startswith(("http://", "https://")):
            target = "http://" + target

        icon, label, scanner = self._scanners[key]
        section = self._add_result_section(key, icon, label)
        section.set_content_widget(_label("Running...", size=11, color=TEXT_DIM))

        w = _ReconWorker(scanner, target)
        w.done.connect(lambda r, k=key: self._on_result(k, r))
        w.start()
        self._workers[key] = w
        self.status_lbl.setText(f"Running {label} on {target} ...")

    def _on_result(self, name, result):
        self._results[name] = result
        icon, label, _ = self._scanners[name]
        section = self._sections.get(name)
        if section:
            widget = self._build_content(name, result)
            section.set_content_widget(widget)
        if name in self._workers:
            del self._workers[name]
        if not self._workers and hasattr(self, '_check_timer'):
            self._check_timer.stop()
            self.btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.status_lbl.setText(f"Recon complete — {len(self._results)} results")

    def _check_done(self):
        if not self._workers:
            self._check_timer.stop()
            self.btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.status_lbl.setText(f"Recon complete — {len(self._results)} results")

    def _stop_all(self):
        for w in self._workers.values():
            w.terminate()
            w.wait(1000)
        self._workers.clear()
        if hasattr(self, '_check_timer'):
            self._check_timer.stop()
        self.btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_lbl.setText("Stopped")

    def _build_content(self, key, data):
        w = QWidget()
        l = QVBoxLayout(w)
        l.setContentsMargins(8, 6, 8, 6)
        l.setSpacing(2)

        if data.get("error"):
            l.addWidget(_label(f"⚠ {data['error']}", size=12, color=YELLOW))

        if key == "deepwhois":
            for k2 in ["source", "domain_name", "registrar", "creation_date", "expiration_date", "age_days", "dnssec", "registrant_org", "emails"]:
                if data.get(k2) is not None and data.get(k2) != "N/A":
                    val = data[k2]
                    if isinstance(val, list):
                        val = ", ".join(str(v) for v in val[:5])
                    l.addWidget(_label(f"{k2.replace('_',' ').title()}: {val}", size=11))
            if data.get("raw_snippet"):
                l.addWidget(_label("Raw snippet:", size=10, color=TEXT_DIM, bold=True))
                l.addWidget(_label(data["raw_snippet"][:400], size=9, mono=True, color=TEXT_DIM))

        elif key == "advdns":
            for rtype, vals in data.get("records", {}).items():
                if vals:
                    display = ", ".join(str(v) for v in vals[:5])
                    l.addWidget(_label(f"[{rtype}] {display}", size=10, mono=True))
            if data.get("reverse"):
                l.addWidget(_label(f"Reverse DNS: {', '.join(data['reverse'][:3])}", size=10, mono=True))
            l.addWidget(_label(f"DNSSEC: {'Yes' if data.get('dnssec') else 'No'}", size=11,
                                 color=GREEN if data.get('dnssec') else YELLOW))

        elif key == "sslchain":
            chain = data.get("cert_chain", [])
            l.addWidget(_label(f"Chain length: {len(chain)} cert(s)", size=11))
            for cert in chain:
                for ckey in ["subject", "issuer", "notBefore", "notAfter", "serial"]:
                    if cert.get(ckey):
                        l.addWidget(_label(f"  {ckey}: {cert[ckey]}", size=9, mono=True, color=TEXT_MID))
                l.addWidget(_divider())
            if data.get("tls_version"):
                color = RED if data.get("weak_tls") else GREEN
                l.addWidget(_label(f"TLS: {data['tls_version']}" +
                                   (" ⚠ WEAK" if data.get('weak_tls') else " ✅"),
                                   size=12, color=color, bold=True))
            if data.get("cipher"):
                l.addWidget(_label(f"Cipher: {data['cipher']}", size=10, mono=True))

        elif key == "port":
            l.addWidget(_label(f"Open ports: {data.get('total_open', 0)}", size=12, bold=True))
            for entry in data.get("open_ports", []):
                l.addWidget(_label(
                    f"  {entry['port']}/{entry['protocol']}  {entry['state']}  {entry['service']}",
                    size=10, mono=True,
                    color=YELLOW if entry['port'] not in (80, 443) else TEXT_MID
                ))
            if data.get("os_guess"):
                l.addWidget(_label(f"OS: {data['os_guess']}", size=11, color=TEXT_MID))

        elif key == "tracer":
            l.addWidget(_label(f"Hops: {data.get('hop_count', 0)}", size=12, bold=True))
            for hop in data.get("hops", []):
                l.addWidget(_label(f"  {hop}", size=9, mono=True, color=TEXT_MID))
            if data.get("asn_info"):
                l.addWidget(_label("ASN info:", size=11, bold=True))
                for asn in data["asn_info"]:
                    l.addWidget(_label(f"  {asn}", size=9, mono=True, color=ACCENT))

        elif key == "secheaders":
            score = data.get("score", 0)
            color = GREEN if score >= 75 else YELLOW if score >= 50 else RED
            l.addWidget(_label(f"Security Headers Score: {score}/100", size=13, color=color, bold=True))
            if data.get("present"):
                l.addWidget(_label(f"Present ({len(data['present'])}):", size=11, color=GREEN, bold=True))
                for h in data["present"]:
                    l.addWidget(_label(f"  ✅ {h['header']}: {h['value'][:60]}", size=9, mono=True))
            if data.get("missing"):
                l.addWidget(_label(f"Missing ({len(data['missing'])}):", size=11, color=YELLOW, bold=True))
                for h in data["missing"]:
                    l.addWidget(_label(f"  ❌ {h['header']} — {h['purpose']}", size=9, color=YELLOW))
            if data.get("cookies"):
                l.addWidget(_label("Cookie issues:", size=11, color=YELLOW, bold=True))
                for issue in data["cookies"]:
                    l.addWidget(_label(f"  ⚠ {issue}", size=10, color=YELLOW))

        elif key == "shodan":
            l.addWidget(_label(f"IP: {data.get('ip', 'N/A')}", size=12, bold=True))
            l.addWidget(_label(f"Org: {data.get('org', 'N/A')}  ASN: {data.get('asn', 'N/A')}", size=11))
            l.addWidget(_label(f"Country: {data.get('country', 'N/A')}  OS: {data.get('os', 'N/A')}", size=11))
            if data.get("tags"):
                l.addWidget(_label(f"Tags: {', '.join(data['tags'])}", size=11, color=YELLOW))
            if data.get("ports"):
                l.addWidget(_label(f"Ports: {', '.join(data['ports'][:15])}", size=10, mono=True))
            if data.get("vulns"):
                l.addWidget(_label(f"⚠ Known Vulns ({data.get('total_vulns', 0)}):", size=11, color=RED, bold=True))
                for v in data["vulns"]:
                    l.addWidget(_label(f"  {v}", size=10, color=RED))
            if data.get("services"):
                l.addWidget(_label("Services:", size=11, bold=True))
                for svc in data["services"]:
                    l.addWidget(_label(
                        f"  {svc['port']}/{svc['transport']}  {svc['product']} {svc['version']}",
                        size=9, mono=True, color=TEXT_MID
                    ))

        elif key == "sqli":
            risk = data.get("risk", "unknown")
            color = RED if risk == "high" else GREEN
            l.addWidget(_label(f"Risk: {risk.upper()}", size=13, color=color, bold=True))
            if data.get("finding"):
                l.addWidget(_label(data["finding"], size=12))
            if data.get("vulnerable_params"):
                l.addWidget(_label("Vulnerable Parameters:", size=11, color=RED, bold=True))
                for p in data["vulnerable_params"]:
                    l.addWidget(_label(f"  ⚠ {p}", size=10, color=RED))
            if data.get("forms"):
                l.addWidget(_label(f"Forms found: {len(data['forms'])}", size=11))

        l.addStretch()
        return w


class _ReconWorker(QThread):
    """Worker thread for a single CLI scanner."""
    done = pyqtSignal(dict)

    def __init__(self, scanner, target):
        super().__init__()
        self.scanner = scanner
        self.target = target

    def run(self):
        try:
            result = self.scanner.analyze(self.target)
        except Exception as e:
            result = {"error": str(e)}
        self.done.emit(result)


# ─────────────────────────────────────────────────────────────────────────────
# TAB 3 — HISTORY
# ─────────────────────────────────────────────────────────────────────────────
class HistoryTab(QWidget):
    def __init__(self):
        super().__init__()
        self._build_ui()
        self._load_history()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20,20,20,20)
        root.setSpacing(12)

        # Stats row
        stats_row = QHBoxLayout()
        self.stat_total = self._badge("0","Total",ACCENT)
        self.stat_phish = self._badge("0","Phishing",RED)
        self.stat_safe = self._badge("0","Safe",GREEN)
        stats_row.addWidget(self.stat_total)
        stats_row.addWidget(self.stat_phish)
        stats_row.addWidget(self.stat_safe)
        stats_row.addStretch()
        root.addLayout(stats_row)

        # Toolbar
        toolbar = QHBoxLayout()
        self.refresh_btn = QPushButton("   Refresh")
        self.refresh_btn.setMinimumHeight(36)
        self.refresh_btn.clicked.connect(self._load_history)
        self.clear_btn = QPushButton("   Clear All")
        self.clear_btn.setObjectName("secondary")
        self.clear_btn.setMinimumHeight(36)
        self.clear_btn.clicked.connect(self._clear_history)
        self.export_btn = QPushButton("   Export CSV")
        self.export_btn.setObjectName("secondary")
        self.export_btn.setMinimumHeight(36)
        self.export_btn.clicked.connect(self._export_csv)
        toolbar.addWidget(self.refresh_btn)
        toolbar.addWidget(self.clear_btn)
        toolbar.addWidget(self.export_btn)
        toolbar.addStretch()
        root.addLayout(toolbar)

        self.table = QTableWidget()
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        root.addWidget(self.table)

    def _badge(self, value, label, color):
        f = QFrame()
        f.setStyleSheet(f"QFrame {{ background:{color}18; border:1px solid {color}44; border-radius:6px; }}")
        v = QVBoxLayout(f)
        v.setContentsMargins(10,6,10,6)
        v.setSpacing(2)
        val = _label(value, size=16, bold=True, mono=True)
        val.setStyleSheet(f"color:{color}; font-size:16px; font-weight:700; font-family:{MONO}; background:transparent; border:none;")
        val.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl = _label(label, size=10, color=TEXT_MID)
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        v.addWidget(val)
        v.addWidget(lbl)
        f._val_lbl = val
        return f

    def _update_badge(self, badge, value):
        badge._val_lbl.setText(str(value))

    def _load_history(self):
        try:
            from history_log import get_history, get_stats
            stats = get_stats()
            history = get_history()
        except Exception:
            history = []
            stats = {"total":0,"phishing":0,"safe":0}
        self._update_badge(self.stat_total, stats["total"])
        self._update_badge(self.stat_phish, stats["phishing"])
        self._update_badge(self.stat_safe, stats["safe"])
        cols = ["ID","Timestamp","URL","ML Result","Confidence %","Domain Age","Domain Suspicious","VT Malicious","VT Error"]
        self.table.setColumnCount(len(cols))
        self.table.setHorizontalHeaderLabels(cols)
        self.table.setRowCount(len(history))
        pc = QColor(RED); pc.setAlpha(40)
        sc = QColor(GREEN); sc.setAlpha(25)
        for r, row in enumerate(history):
            vals = [
                str(row.get("id","")), row.get("timestamp","")[:19], row.get("url",""),
                row.get("ml_result",""), str(row.get("ml_confidence","")),
                str(row["domain_age"]) if row.get("domain_age") is not None else "",
                "Yes" if row.get("domain_suspicious") else "No" if row.get("domain_suspicious") is not None else "",
                str(row["vt_malicious"]) if row.get("vt_malicious") is not None else "",
                row.get("vt_error","") or "",
            ]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(v)
                if row.get("ml_result") == "Phishing": item.setBackground(pc)
                elif row.get("ml_result") == "Safe": item.setBackground(sc)
                self.table.setItem(r, c, item)

    def _clear_history(self):
        if QMessageBox.question(self,"Clear History","Delete all scan history?",
            QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        try:
            from history_log import clear_history
            clear_history()
        except Exception: pass
        self._load_history()

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self,"Export History","phishguard_history.csv","CSV (*.csv)")
        if not path: return
        try:
            from history_log import get_history
            history = get_history(limit=10000)
            if not history:
                QMessageBox.information(self,"Export","No history to export."); return
            with open(path,"w",newline="") as f:
                w = csv.DictWriter(f, fieldnames=history[0].keys())
                w.writeheader()
                w.writerows(history)
            QMessageBox.information(self,"Export",f"Exported {len(history)} records.")
        except Exception as e:
            QMessageBox.critical(self,"Error",str(e))


# ─────────────────────────────────────────────────────────────────────────────
# TAB 3 — SETTINGS
# ─────────────────────────────────────────────────────────────────────────────
class SettingsTab(QWidget):
    def __init__(self, config=None, on_config_change=None):
        super().__init__()
        self._config = config or {}
        self._on_change = on_config_change
        self._build_ui()

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20,20,20,20)
        root.setSpacing(16)

        root.addWidget(_label("Settings", size=18, bold=True))
        root.addWidget(_label("Configure API keys, thresholds, and app behavior.", size=12, color=TEXT_MID))
        root.addWidget(_divider())

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        container = QWidget()
        form = QFormLayout(container)
        form.setContentsMargins(0,0,0,0)
        form.setSpacing(12)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        # ── API Keys ────────────────────────────────────────────────────────
        form.addRow(_label("API Keys", size=13, bold=True, color=ACCENT))

        self.vt_key_input = QLineEdit()
        self.vt_key_input.setPlaceholderText("VirusTotal API key")
        self.vt_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.vt_key_input.setText(os.environ.get("VIRUSTOTAL_API_KEY",""))
        form.addRow("VirusTotal Key:", self.vt_key_input)

        self.abuse_key_input = QLineEdit()
        self.abuse_key_input.setPlaceholderText("AbuseIPDB API key")
        self.abuse_key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.abuse_key_input.setText(os.environ.get("ABUSEIPDB_API_KEY",""))
        form.addRow("AbuseIPDB Key:", self.abuse_key_input)

        # ── Risk Thresholds ─────────────────────────────────────────────────
        form.addRow(_label("Risk Thresholds", size=13, bold=True, color=ACCENT))

        self.threshold_high = QSpinBox()
        self.threshold_high.setRange(50, 100)
        self.threshold_high.setValue(self._config.get("risk_threshold_high", 70))
        form.addRow("High Risk ≥:", self.threshold_high)

        self.threshold_medium = QSpinBox()
        self.threshold_medium.setRange(10, 80)
        self.threshold_medium.setValue(self._config.get("risk_threshold_medium", 40))
        form.addRow("Medium Risk ≥:", self.threshold_medium)

        # ── Webhook ─────────────────────────────────────────────────────────
        form.addRow(_label("Notifications", size=13, bold=True, color=ACCENT))

        self.webhook_input = QLineEdit()
        self.webhook_input.setPlaceholderText("https://hooks.slack.com/services/…")
        self.webhook_input.setText(self._config.get("webhook_url",""))
        form.addRow("Webhook URL:", self.webhook_input)

        # ── Appearance ──────────────────────────────────────────────────────
        form.addRow(_label("Appearance", size=13, bold=True, color=ACCENT))

        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["Dark","Light"])
        self.theme_combo.setCurrentText(self._config.get("theme","dark").title())
        form.addRow("Theme:", self.theme_combo)

        # ── Save button ─────────────────────────────────────────────────────
        save_btn = QPushButton("    Save Settings")
        save_btn.setMinimumHeight(40)
        save_btn.clicked.connect(self._save)
        form.addRow(save_btn)

        # ── Test webhook ────────────────────────────────────────────────────
        test_btn = QPushButton("   Test Webhook")
        test_btn.setObjectName("secondary")
        test_btn.setMinimumHeight(36)
        test_btn.clicked.connect(self._test_webhook)
        form.addRow(test_btn)

        form.addRow("", QLabel(""))  # spacer
        scroll.setWidget(container)
        root.addWidget(scroll)

    def _save(self):
        self._config.update({
            "risk_threshold_high": self.threshold_high.value(),
            "risk_threshold_medium": self.threshold_medium.value(),
            "webhook_url": self.webhook_input.text().strip(),
            "theme": self.theme_combo.currentText().lower(),
        })
        _save_config(self._config)
        # Update .env file
        env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        env_lines = []
        if os.path.exists(env_path):
            with open(env_path) as f:
                env_lines = f.readlines()
        # Update or add keys
        def set_env(lines, key, val):
            found = False
            for i, line in enumerate(lines):
                if line.strip().startswith(f"{key}="):
                    lines[i] = f'{key}="{val}"\n'
                    found = True
                    break
            if not found and val:
                lines.append(f'{key}="{val}"\n')
            return lines
        env_lines = set_env(env_lines, "VIRUSTOTAL_API_KEY", self.vt_key_input.text().strip())
        env_lines = set_env(env_lines, "ABUSEIPDB_API_KEY", self.abuse_key_input.text().strip())
        with open(env_path, "w") as f:
            f.writelines(env_lines)
        os.environ["VIRUSTOTAL_API_KEY"] = self.vt_key_input.text().strip()
        os.environ["ABUSEIPDB_API_KEY"] = self.abuse_key_input.text().strip()
        if self._on_change: self._on_change(self._config)
        QMessageBox.information(self,"Settings","Settings saved. Restart to apply API keys to active scanners.")

    def _test_webhook(self):
        url = self.webhook_input.text().strip()
        if not url:
            QMessageBox.warning(self,"Webhook","Enter a webhook URL first."); return
        try:
            res = requests.post(url, json={"text":" PhishGuard Enterprise webhook test successful!"}, timeout=10)
            if res.status_code in (200,204):
                QMessageBox.information(self,"Webhook","Test sent successfully!")
            else:
                QMessageBox.warning(self,"Webhook",f"Response: HTTP {res.status_code}")
        except Exception as e:
            QMessageBox.critical(self,"Webhook",f"Failed: {e}")


# ── Webhook notification helper ─────────────────────────────────────────────
def send_webhook_notification(webhook_url: str, title: str, message: str, color: str = ACCENT) -> bool:
    """Send a formatted webhook notification to Slack/Discord/Teams."""
    if not webhook_url:
        return False
    try:
        payload = {
            "embeds": [{
                "title": title,
                "description": message,
                "color": int(color.lstrip("#"), 16) if color.startswith("#") else 0x3d7aed,
                "timestamp": datetime.utcnow().isoformat(),
                "footer": {"text": "PhishGuard Enterprise"},
            }]
        } if "discord" in webhook_url.lower() else {
            "text": f"*{title}*\n{message}",
        }
        res = requests.post(webhook_url, json=payload, timeout=10)
        return res.status_code in (200, 204)
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# MAIN WINDOW — System Tray + Session Persistence
# ─────────────────────────────────────────────────────────────────────────────
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._tray_icon = None
        self.setWindowTitle("PhishGuard Enterprise")
        self.setMinimumSize(QSize(1000, 660))
        self.resize(QSize(1180, 720))
        self._config = _load_config()
        self._init_scanners()
        self._build_ui()
        self._setup_tray()
        self._restore_session()

    def _setup_tray(self):
        """Setup system tray icon for background/minimize-to-tray operation."""
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        
        self._tray_icon = QSystemTrayIcon(self)
        try:
            self._tray_icon.setIcon(QIcon.fromTheme("applications-internet"))
        except Exception:
            self._tray_icon.setIcon(QIcon())
        
        tray_menu = QMenu()
        show_action = QAction("Show PhishGuard", self)
        show_action.triggered.connect(self.show)
        tray_menu.addAction(show_action)
        
        quit_action = QAction("Quit", self)
        quit_action.triggered.connect(self._quit_from_tray)
        tray_menu.addAction(quit_action)
        
        self._tray_icon.setContextMenu(tray_menu)
        self._tray_icon.setToolTip("PhishGuard Enterprise - Phishing Scanner")
        self._tray_icon.show()

    def _restore_session(self):
        """Restore previous session state."""
        session = _load_session()
        if session.get("last_url"):
            self._scan_tab.url_input.setText(session["last_url"])
        if session.get("last_tab"):
            self._tabs.setCurrentIndex(session["last_tab"])

    def closeEvent(self, event):
        """Handle close - minimize to tray or save session and exit."""
        # Save session before closing
        geometry = {
            "x": self.x(), "y": self.y(),
            "width": self.width(), "height": self.height()
        }
        _save_session(
            url=self._scan_tab.url_input.text(),
            tab=self._tabs.currentIndex(),
            geometry=geometry
        )
        
        if self._tray_icon and self._tray_icon.isSystemTrayAvailable():
            self._tray_icon.hide()
            event.ignore()
            self.hide()
        else:
            event.accept()

    def _quit_from_tray(self):
        """Quit from tray menu."""
        if self._tray_icon:
            self._tray_icon.hide()
        QApplication.instance().quit()

    def _init_scanners(self):
        self.nlp = NLPPhishingScanner()
        self.vt = VirusTotalScanner(os.environ.get("VIRUSTOTAL_API_KEY",""))
        self.domain = DomainScanner()
        _S = _EXTRA_SCANNERS
        _vt = os.environ.get("VIRUSTOTAL_API_KEY","")
        _abuse = os.environ.get("ABUSEIPDB_API_KEY","")
        self.ssl_scanner      = _S.get("SSLScanner", object)()
        self.dns_scanner       = _S.get("DNSScanner", object)()
        self.redirect_scanner  = _S.get("RedirectScanner", object)()
        self.urlhaus_scanner   = _S.get("URLhausScanner", object)()
        self.abuseipdb_scanner = _S.get("AbuseIPDBScanner", object)(api_key=_abuse)
        self.hash_scanner      = _S.get("HashScanner", object)(vt_api_key=_vt)
        self.whois_scanner     = _S.get("FullWHOISScanner", object)()
        self.page_scanner      = _S.get("PageContentScanner", object)()
        # CLI scanners
        self.deepwhois_scanner  = _S.get("DeepWHOISScanner", object)()
        self.advdns_scanner     = _S.get("AdvancedDNSScanner", object)()
        self.sslchain_scanner   = _S.get("SSLChainScanner", object)()
        self.port_scanner       = _S.get("PortScanner", object)()
        self.tracer_scanner     = _S.get("NetworkTracerScanner", object)()
        self.secheaders_scanner = _S.get("SecHeadersScanner", object)()
        self.shodan_scanner     = _S.get("ShodanScanner", object)(api_key=os.environ.get("SHODAN_API_KEY",""))
        self.sqli_scanner       = _S.get("SQLiScanner", object)()

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0,0,0,0)
        outer.setSpacing(0)

        # ── Top bar ──────────────────────────────────────────────────────────
        topbar = QFrame()
        topbar.setFixedHeight(52)
        topbar.setStyleSheet(f"QFrame {{ background:{BG_PANEL}; border-bottom:1px solid {BORDER}; }}")
        tb = QHBoxLayout(topbar)
        tb.setContentsMargins(20,0,20,0)
        logo = _label("  PhishGuard Enterprise", size=14, bold=True)
        badge = _label("SOC DASHBOARD", size=9, color=ACCENT, bold=True)
        badge.setStyleSheet(f"color:{ACCENT}; background:{ACCENT}1a; border:1px solid {ACCENT}44; border-radius:4px; padding:2px 8px; font-family:{MONO}; letter-spacing:1px;")
        tb.addWidget(logo)
        tb.addWidget(badge)
        tb.addStretch()
        self.status_lbl = _label("Ready", size=11, color=TEXT_MID)
        tb.addWidget(self.status_lbl)
        outer.addWidget(topbar)

        # ── Tabs ─────────────────────────────────────────────────────────────
        tabs = QTabWidget()
        tabs.setDocumentMode(True)

        _sk = {
            "ssl_scanner": self.ssl_scanner, "dns_scanner": self.dns_scanner,
            "redirect_scanner": self.redirect_scanner, "urlhaus_scanner": self.urlhaus_scanner,
            "abuseipdb_scanner": self.abuseipdb_scanner, "hash_scanner": self.hash_scanner,
            "whois_scanner": self.whois_scanner, "page_scanner": self.page_scanner,
            "deepwhois_scanner": self.deepwhois_scanner, "advdns_scanner": self.advdns_scanner,
            "sslchain_scanner": self.sslchain_scanner, "port_scanner": self.port_scanner,
            "tracer_scanner": self.tracer_scanner, "secheaders_scanner": self.secheaders_scanner,
            "shodan_scanner": self.shodan_scanner, "sqli_scanner": self.sqli_scanner,
        }

        self._scan_tab = ScanTab(self.nlp, self.vt, self.domain, **_sk)
        self._recon_tab = ReconTab(self.deepwhois_scanner, self.advdns_scanner,
                                   self.sslchain_scanner, self.port_scanner,
                                   self.tracer_scanner, self.secheaders_scanner,
                                   self.shodan_scanner, self.sqli_scanner)
        self._history_tab = HistoryTab()
        self._settings_tab = SettingsTab(self._config, self._on_config_change)
        self._schedule_tab = ScheduleTab(self._scan_tab, self._config)

        self._tabs = tabs  # Store reference for session restoration
        tabs.addTab(self._scan_tab, "    Scan")
        tabs.addTab(self._recon_tab, "    Recon")
        tabs.addTab(self._history_tab, "   History")
        tabs.addTab(self._schedule_tab, "  Schedule")
        tabs.addTab(self._settings_tab, "   Settings")
        outer.addWidget(tabs)

    def _on_config_change(self, cfg):
        self._config = cfg


# ─────────────────────────────────────────────────────────────────────────────
# WEBHOOK NOTIFICATIONS
# ─────────────────────────────────────────────────────────────────────────────
def send_webhook_notification(webhook_url: str, result: dict, risk_score: int, target_url: str):
    """Send a webhook notification for high-risk scan results."""
    if not webhook_url:
        return
    
    try:
        # Determine risk level
        if risk_score >= 70:
            level = "🔴 HIGH RISK"
            color = 0xff4b4b  # Red
        elif risk_score >= 40:
            level = "🟡 MEDIUM RISK"
            color = 0xf5a623  # Yellow
        else:
            level = "🟢 LOW RISK"
            color = 0x00d48a  # Green
        
        # Build summary from scan results
        ml = result.get("ml", {})
        vt = result.get("vt", {})
        dom = result.get("dom", {})
        ssl = result.get("ssl", {})
        page = result.get("page", {})
        
        summary_lines = []
        if ml.get("is_phishing"):
            summary_lines.append(f"🤖 ML: Phishing detected ({ml.get('confidence', 0)}% confidence)")
        else:
            summary_lines.append(f"🤖 ML: Safe ({ml.get('confidence', 0)}% confidence)")
        
        if dom.get("suspicious"):
            summary_lines.append(f"🕵️ Domain: Suspicious (age: {dom.get('age_days', 'N/A')} days)")
        
        vt_stats = vt.get("stats", {})
        if vt_stats.get("malicious", 0) > 0:
            summary_lines.append(f"🚨 VirusTotal: {vt_stats['malicious']} malicious engines")
        
        if ssl.get("is_expired") or ssl.get("is_self_signed"):
            summary_lines.append("🔒 SSL: Expired or self-signed certificate")
        
        if page.get("indicators"):
            summary_lines.append(f"📄 Page: {len(page['indicators'])} risk indicators")
        
        # Build payload (Discord/Slack compatible)
        payload = {
            "embeds": [{
                "title": f"PhishGuard Scan Alert — {level}",
                "description": f"Target: `{target_url}`\nRisk Score: **{risk_score}/100**\n\n" + "\n".join(summary_lines),
                "color": color,
                "footer": {"text": f"PhishGuard Enterprise • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"},
            }]
        }
        
        # Slack-compatible fallback
        if "slack" in webhook_url.lower() or "hooks.slack.com" in webhook_url:
            slack_payload = {
                "text": f"*PhishGuard Alert:* {level} for {target_url} (Score: {risk_score}/100)",
                "attachments": [{
                    "color": f"#{color:06x}",
                    "fields": [{"title": k, "value": v, "short": True} for k, v in [
                        ("ML Result", "Phishing" if ml.get("is_phishing") else "Safe"),
                        ("Domain Age", f"{dom.get('age_days', 'N/A')} days"),
                        ("VT Malicious", str(vt_stats.get("malicious", 0))),
                        ("SSL Issues", "Yes" if (ssl.get("is_expired") or ssl.get("is_self_signed")) else "No"),
                    ]],
                }]
            }
            payload = slack_payload
        
        requests.post(webhook_url, json=payload, timeout=10)
    except Exception:
        pass  # Silent fail - don't break scan on webhook error


# ─────────────────────────────────────────────────────────────────────────────
# SCHEDULE TAB
# ─────────────────────────────────────────────────────────────────────────────
class ScheduleTab(QWidget):
    """Tab for managing scheduled scans with APScheduler."""
    
    def __init__(self, scan_tab_ref, config):
        super().__init__()
        self._scan_tab = scan_tab_ref
        self._config = config
        self._scheduler = None
        self._schedules = _load_schedules()  # {schedule_id: {target, cron, enabled, notify, ...}}
        self._init_scheduler()
        self._build_ui()
        self._load_schedules_to_ui()
    
    def _init_scheduler(self):
        """Initialize APScheduler if available."""
        if APSCHEDULER_AVAILABLE:
            try:
                jobstore_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard_jobs.sqlite")
                jobstores = {"default": SQLAlchemyJobStore(url=f"sqlite:///{jobstore_path}")}
                self._scheduler = BackgroundScheduler(jobstores=jobstores)
                self._scheduler.start()
                # Restore scheduled jobs
                for sid, sched in self._schedules.items():
                    if sched.get("enabled", True):
                        self._add_job_to_scheduler(sid, sched)
            except Exception as e:
                print(f"[ScheduleTab] Scheduler init failed: {e}")
                self._scheduler = None
    
    def _add_job_to_scheduler(self, schedule_id: str, sched: dict):
        """Add a scheduled job to APScheduler."""
        if not self._scheduler or not APSCHEDULER_AVAILABLE:
            return
        
        target = sched.get("target", "")
        cron_expr = sched.get("cron", "0 9 * * *")  # default 9 AM daily
        notify = sched.get("notify", True)
        
        def run_scheduled_scan():
            """Run the scan and send webhook if enabled."""
            try:
                # Run scan using the scan tab's logic
                result = self._run_full_scan(target)
                risk = self._calculate_risk(result)
                if notify and self._config.get("webhook_url"):
                    send_webhook_notification(self._config["webhook_url"], result, risk, target)
            except Exception as e:
                print(f"[Scheduled scan] Error: {e}")
        
        try:
            # Parse cron expression (minute hour day month day_of_week)
            parts = cron_expr.split()
            if len(parts) == 5:
                trigger = CronTrigger(
                    minute=parts[0], hour=parts[1], day=parts[2],
                    month=parts[3], day_of_week=parts[4]
                )
            else:
                # Fallback to daily at 9 AM
                trigger = CronTrigger(hour=9, minute=0)
            
            self._scheduler.add_job(
                run_scheduled_scan,
                trigger=trigger,
                id=schedule_id,
                replace_existing=True,
                max_instances=1,
            )
        except Exception as e:
            print(f"[ScheduleTab] Failed to add job {schedule_id}: {e}")
    
    def _remove_job_from_scheduler(self, schedule_id: str):
        """Remove a job from APScheduler."""
        if self._scheduler and APSCHEDULER_AVAILABLE:
            try:
                self._scheduler.remove_job(schedule_id)
            except Exception:
                pass
    
    def _run_full_scan(self, target_url: str) -> dict:
        """Run all scanners on a target URL (blocking, for scheduled runs)."""
        # Reuse the scan tab's scanners
        nlp = self._scan_tab.nlp
        vt = self._scan_tab.vt
        dom = self._scan_tab.domain
        
        result = {
            "ml": nlp.analyze(target_url),
            "vt": vt.analyze(target_url),
            "dom": dom.analyze(target_url),
        }
        
        # Run additional scanners
        for name, scanner in [
            ("ssl", self._scan_tab.ssl_scanner),
            ("dns", self._scan_tab.dns_scanner),
            ("redirect", self._scan_tab.redirect_scanner),
            ("urlhaus", self._scan_tab.urlhaus_scanner),
            ("abuseipdb", self._scan_tab.abuseipdb_scanner),
            ("whois", self._scan_tab.whois_scanner),
            ("page", self._scan_tab.page_scanner),
        ]:
            if scanner:
                try:
                    result[name] = scanner.analyze(target_url)
                except Exception as e:
                    result[name] = {"error": str(e)}
        
        return result
    
    def _calculate_risk(self, result: dict) -> int:
        """Calculate composite risk score (copied from ScanTab)."""
        score = 0
        ml = result.get("ml", {})
        if ml.get("is_phishing"): score += int(ml.get("confidence", 0) * 0.35)
        dom = result.get("dom", {})
        if dom.get("suspicious"): score += 15
        vt = result.get("vt", {})
        if vt.get("stats"): score += min(vt["stats"].get("malicious", 0) * 3, 15)
        ssl = result.get("ssl", {})
        if ssl.get("is_expired") or ssl.get("is_self_signed"): score += 10
        page = result.get("page", {})
        score += min(len(page.get("indicators", [])) * 3, 15)
        whois = result.get("whois", {})
        if whois.get("age_days") is not None and whois["age_days"] < 30: score += 10
        return min(score, 100)
    
    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(12)
        
        if not APSCHEDULER_AVAILABLE:
            root.addWidget(_label(
                "⚠ APScheduler not installed. Run: `pip install apscheduler`",
                size=12, color=YELLOW
            ))
        
        # Header
        root.addWidget(_label("Scheduled Scans", size=18, bold=True))
        root.addWidget(_label(
            "Automatically scan targets on a cron schedule. High-risk results can trigger webhooks.",
            size=12, color=TEXT_MID
        ))
        root.addWidget(_divider())
        
        # Add schedule form
        form_frame = QFrame()
        form_frame.setStyleSheet(f"QFrame {{ background:{BG_CARD}; border:1px solid {BORDER}; border-radius:8px; }}")
        form_layout = QFormLayout(form_frame)
        form_layout.setContentsMargins(16, 16, 16, 16)
        form_layout.setSpacing(10)
        
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("https://example.com")
        self.target_input.setMinimumHeight(36)
        form_layout.addRow("Target URL:", self.target_input)
        
        self.cron_input = QLineEdit()
        self.cron_input.setPlaceholderText("0 9 * * *  (daily at 9:00 AM)")
        self.cron_input.setMinimumHeight(36)
        self.cron_input.setText("0 9 * * *")
        form_layout.addRow("Cron Expression:", self.cron_input)
        
        self.cron_help = _label(
            "Format: minute hour day month day_of_week  •  * = any  •  Examples: 0 9 * * * = daily 9AM, 0 */6 * * * = every 6 hours",
            size=10, color=TEXT_DIM
        )
        self.cron_help.setWordWrap(True)
        form_layout.addRow("", self.cron_help)
        
        self.enabled_check = QCheckBox("Enabled")
        self.enabled_check.setChecked(True)
        form_layout.addRow("", self.enabled_check)
        
        self.notify_check = QCheckBox("Send webhook on high-risk findings")
        self.notify_check.setChecked(True)
        form_layout.addRow("", self.notify_check)
        
        btn_row = QHBoxLayout()
        self.add_btn = QPushButton("  ➕  Add Schedule")
        self.add_btn.setMinimumHeight(36)
        self.add_btn.clicked.connect(self._add_schedule)
        btn_row.addWidget(self.add_btn)
        form_layout.addRow("", btn_row)
        
        root.addWidget(form_frame)
        
        # Schedule list
        root.addWidget(_label("Active Schedules", size=13, bold=True, color=ACCENT))
        
        self.list_widget = QTableWidget()
        self.list_widget.setColumnCount(6)
        self.list_widget.setHorizontalHeaderLabels([
            "ID", "Target", "Cron", "Enabled", "Notify", "Actions"
        ])
        self.list_widget.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.list_widget.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.list_widget.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.list_widget.setAlternatingRowColors(True)
        root.addWidget(self.list_widget)
        
        # Control buttons
        ctrl_row = QHBoxLayout()
        self.refresh_btn = QPushButton("  🔄  Refresh")
        self.refresh_btn.setObjectName("secondary")
        self.refresh_btn.clicked.connect(self._load_schedules_to_ui)
        ctrl_row.addWidget(self.refresh_btn)
        ctrl_row.addStretch()
        root.addLayout(ctrl_row)
    
    def _add_schedule(self):
        target = self.target_input.text().strip()
        cron = self.cron_input.text().strip()
        enabled = self.enabled_check.isChecked()
        notify = self.notify_check.isChecked()
        
        if not target:
            QMessageBox.warning(self, "Schedule", "Enter a target URL.")
            return
        if not cron:
            QMessageBox.warning(self, "Schedule", "Enter a cron expression.")
            return
        
        # Validate cron format (basic)
        parts = cron.split()
        if len(parts) != 5:
            QMessageBox.warning(self, "Schedule", "Cron expression must have 5 fields (minute hour day month day_of_week).")
            return
        
        # Generate ID
        schedule_id = f"sched_{int(datetime.now().timestamp())}"
        
        schedule = {
            "id": schedule_id,
            "target": target,
            "cron": cron,
            "enabled": enabled,
            "notify": notify,
            "created": datetime.now().isoformat(),
        }
        
        self._schedules[schedule_id] = schedule
        _save_schedules(self._schedules)
        
        # Add to scheduler
        if enabled and self._scheduler:
            self._add_job_to_scheduler(schedule_id, schedule)
        
        self._load_schedules_to_ui()
        self.target_input.clear()
        QMessageBox.information(self, "Schedule", f"Added schedule for {target}")
    
    def _load_schedules_to_ui(self):
        self.list_widget.setRowCount(len(self._schedules))
        for row, (sid, sched) in enumerate(self._schedules.items()):
            self.list_widget.setItem(row, 0, QTableWidgetItem(sid[:20]))
            self.list_widget.setItem(row, 1, QTableWidgetItem(sched.get("target", "")))
            self.list_widget.setItem(row, 2, QTableWidgetItem(sched.get("cron", "")))
            self.list_widget.setItem(row, 3, QTableWidgetItem("✅" if sched.get("enabled") else "❌"))
            self.list_widget.setItem(row, 4, QTableWidgetItem("✅" if sched.get("notify") else "❌"))
            
            # Actions cell
            actions_widget = QWidget()
            actions_layout = QHBoxLayout(actions_widget)
            actions_layout.setContentsMargins(4, 2, 4, 2)
            actions_layout.setSpacing(4)
            
            toggle_btn = QPushButton("Disable" if sched.get("enabled") else "Enable")
            toggle_btn.setObjectName("secondary")
            toggle_btn.setFixedWidth(80)
            toggle_btn.clicked.connect(lambda checked, s=sid: self._toggle_schedule(s))
            actions_layout.addWidget(toggle_btn)
            
            del_btn = QPushButton("Delete")
            del_btn.setObjectName("secondary")
            del_btn.setFixedWidth(70)
            del_btn.clicked.connect(lambda checked, s=sid: self._delete_schedule(s))
            actions_layout.addWidget(del_btn)
            
            self.list_widget.setCellWidget(row, 5, actions_widget)
    
    def _toggle_schedule(self, schedule_id: str):
        if schedule_id in self._schedules:
            self._schedules[schedule_id]["enabled"] = not self._schedules[schedule_id]["enabled"]
            _save_schedules(self._schedules)
            
            if self._schedules[schedule_id]["enabled"]:
                self._add_job_to_scheduler(schedule_id, self._schedules[schedule_id])
            else:
                self._remove_job_from_scheduler(schedule_id)
            
            self._load_schedules_to_ui()
    
    def _delete_schedule(self, schedule_id: str):
        reply = QMessageBox.question(
            self, "Delete Schedule",
            f"Delete schedule {schedule_id}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._remove_job_from_scheduler(schedule_id)
            if schedule_id in self._schedules:
                del self._schedules[schedule_id]
                _save_schedules(self._schedules)
                self._load_schedules_to_ui()
    
    def closeEvent(self, event):
        """Shutdown scheduler on close."""
        if self._scheduler and APSCHEDULER_AVAILABLE:
            try:
                self._scheduler.shutdown(wait=False)
            except Exception:
                pass
        event.accept()


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
def main():
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)  # Keep running when window closed (tray mode)
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window,          QColor(BG))
    palette.setColor(QPalette.ColorRole.WindowText,      QColor(TEXT_HI))
    palette.setColor(QPalette.ColorRole.Base,            QColor(BG_INPUT))
    palette.setColor(QPalette.ColorRole.AlternateBase,   QColor(BG_PANEL))
    palette.setColor(QPalette.ColorRole.ToolTipBase,     QColor(BG_CARD))
    palette.setColor(QPalette.ColorRole.ToolTipText,     QColor(TEXT_HI))
    palette.setColor(QPalette.ColorRole.Text,            QColor(TEXT_HI))
    palette.setColor(QPalette.ColorRole.Button,          QColor(BG_PANEL))
    palette.setColor(QPalette.ColorRole.ButtonText,      QColor(TEXT_HI))
    palette.setColor(QPalette.ColorRole.Highlight,       QColor(ACCENT))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    app.setPalette(palette)
    app.setStyleSheet(QSS)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
