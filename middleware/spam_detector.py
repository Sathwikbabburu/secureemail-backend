"""
Spam Detection Engine — Advanced Multi-Layer Classifier
========================================================
Detection layers:
  1.  Keyword & n-gram analysis          (weighted, category-aware)
  2.  Phishing pattern recognition       (regex + structural)
  3.  URL analysis                       (count, reputation, shorteners, IP-based, homoglyphs)
  4.  Header / sender heuristics         (free domains, numeric usernames, lookalike domains)
  5.  Obfuscation detection              (leet-speak, zero-width chars, Unicode lookalikes)
  6.  Text statistics                    (entropy, caps ratio, exclamations, word repetition)
  7.  Social-engineering signals         (urgency, scarcity, authority abuse, fear tactics)
  8.  Structural anomalies               (subject/body mismatch, invisible text, excessive punctuation)
  9.  Language & encoding anomalies      (mixed scripts, right-to-left abuse, misleading charset)
  10. Reputation / allowlist bypass      (known-good override, trusted-sender reduction)
  11. [Plug-in] ML model integration     (drop your model into _ml_predict)
"""

import re
import math
import unicodedata
import urllib.parse
from collections import Counter
from typing import Tuple, List, Dict, Any


# ──────────────────────────────────────────────────────────────────────────────
# Keyword / Pattern Tables
# ──────────────────────────────────────────────────────────────────────────────

# Each keyword is paired with a weight (0.0-1.0).
# Higher weight = stronger evidence of spam.
WEIGHTED_KEYWORDS: List[Tuple[str, float]] = [
    # ── Financial scams ──
    ("free money",           0.85),
    ("win a prize",          0.85),
    ("you have won",         0.85),
    ("lottery winner",       0.90),
    ("claim your prize",     0.85),
    ("million dollars",      0.80),
    ("billion dollars",      0.80),
    ("bank transfer",        0.75),
    ("wire transfer",        0.75),
    ("western union",        0.75),
    ("moneygram",            0.70),
    ("nigerian prince",      0.95),
    ("inheritance",          0.55),
    ("unclaimed funds",      0.80),
    ("offshore account",     0.80),
    ("confidential business",0.75),
    ("next of kin",          0.85),
    ("beneficiary",          0.50),
    ("funds transfer",       0.70),
    ("diplomatic immunity",  0.85),
    # ── Urgency patterns ──
    ("act now",              0.65),
    ("limited time",         0.60),
    ("expires soon",         0.60),
    ("respond immediately",  0.70),
    ("don't delay",          0.60),
    ("last chance",          0.65),
    ("final notice",         0.70),
    ("24 hours",             0.45),
    ("48 hours",             0.40),
    ("time sensitive",       0.55),
    ("immediate action",     0.65),
    ("act immediately",      0.70),
    # ── Phishing / credential theft ──
    ("verify your account",  0.90),
    ("confirm your identity",0.85),
    ("update your information",0.80),
    ("account suspended",    0.85),
    ("click here to login",  0.90),
    ("your account has been",0.75),
    ("password expired",     0.85),
    ("security alert",       0.70),
    ("unauthorized access",  0.80),
    ("unusual activity",     0.70),
    ("suspicious login",     0.75),
    ("verify your email",    0.70),
    ("confirm your email",   0.65),
    ("reactivate your account",0.80),
    ("validate your account",0.80),
    ("login attempt",        0.65),
    # ── Get-rich / MLM / promotions ──
    ("make money fast",      0.85),
    ("work from home",       0.60),
    ("earn extra income",    0.65),
    ("get rich quick",       0.90),
    ("no experience needed", 0.70),
    ("guaranteed income",    0.75),
    ("passive income",       0.55),
    ("financial freedom",    0.55),
    ("be your own boss",     0.60),
    ("multilevel marketing", 0.75),
    ("network marketing",    0.55),
    ("business opportunity", 0.50),
    ("investment opportunity",0.55),
    ("double your money",    0.85),
    ("risk free",            0.65),
    ("no risk",              0.60),
    # ── Medical / pharma spam ──
    ("lose weight fast",     0.85),
    ("diet pills",           0.80),
    ("miracle cure",         0.85),
    ("no prescription needed",0.85),
    ("cheap medication",     0.80),
    ("online pharmacy",      0.75),
    ("weight loss",          0.50),
    ("enlargement",          0.85),
    ("enhancement pills",    0.85),
    ("herbal remedy",        0.55),
    ("natural cure",         0.50),
    # ── Adult / dating spam ──
    ("hot singles",          0.90),
    ("meet local",           0.75),
    ("dating site",          0.60),
    ("find a match",         0.50),
    ("lonely housewives",    0.95),
    ("adult content",        0.80),
    ("xxx",                  0.85),
    # ── Generic spam signals ──
    ("click here",           0.55),
    ("unsubscribe now",      0.45),
    ("opt out",              0.35),
    ("this is not spam",     0.90),  # ironic self-declaration
    ("not junk",             0.75),
    ("as seen on tv",        0.70),
    ("congratulations",      0.50),
    ("you've been selected", 0.80),
    ("selected for",         0.50),
    ("special offer",        0.55),
    ("exclusive deal",       0.55),
    ("100% free",            0.70),
    ("absolutely free",      0.70),
    ("no cost",              0.50),
    ("satisfaction guaranteed",0.55),
    ("money back guarantee", 0.60),
    ("cancel anytime",       0.40),
]

# Patterns that are strong standalone spam signals
PHISHING_PATTERNS: List[Tuple[str, float]] = [
    # Classic click-to-verify
    (r'(?i)click\s+here\s+to\s+(verify|confirm|update|login|reactivate|validate)', 0.85),
    # Account action threats
    (r'(?i)your\s+(account|password|card|access)\s+(has\s+been\s+|will\s+be\s+)?(suspended|compromised|expired|locked|disabled|terminated)', 0.90),
    # Generic greeting (indicates mass email)
    (r'(?i)\bdear\s+(valued\s+)?(customer|user|member|client|friend|sir|madam)\b', 0.70),
    # Credential harvesting
    (r'(?i)(enter|provide|confirm|submit|send)\s+(your\s+)?(credit\s+card|debit\s+card|card\s+number|ssn|social\s+security|bank\s+(account|details)|password|pin\b)', 0.90),
    # IP-based URLs (no legitimate email uses raw IPs)
    (r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', 0.85),
    # URL shorteners
    (r'https?://(bit\.ly|tinyurl\.com|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly|tiny\.cc|rb\.gy|cutt\.ly|shorturl\.at)/', 0.65),
    # Lottery / prize claim
    (r'(?i)(claim|collect|receive)\s+(your\s+)?(prize|reward|winnings|gift|award)', 0.85),
    # Advance-fee / fund transfer
    (r'(?i)(transfer|move|send|release)\s+.{0,30}(funds?|money|cash|amount)\s+.{0,30}(account|bank)', 0.80),
    # Urgency + action combo
    (r'(?i)(act|respond|reply|call|contact)\s+(now|immediately|today|asap|urgently|within\s+\d+\s+hours?)', 0.70),
    # Secrecy request (social engineering)
    (r'(?i)(keep\s+(this|it)\s+(confidential|secret|private)|do\s+not\s+(tell|inform|share|disclose))', 0.80),
    # "You have been selected / chosen"
    (r'(?i)you\s+(have\s+been|were)\s+(selected|chosen|picked|awarded|approved)', 0.75),
    # Password / OTP request
    (r'(?i)(send|provide|enter|share)\s+(us\s+)?(your\s+)?(password|otp|one.time|verification\s+code|2fa|two.factor)', 0.92),
    # HTML form in body (phishing page redirect)
    (r'(?i)<\s*form\b', 0.80),
    # Data-URI (can hide payloads)
    (r'data:[a-z]+/[a-z]+;base64,', 0.85),
]

# Domains commonly associated with spam / throwaway email
SUSPICIOUS_SENDER_DOMAINS = {
    'mailinator.com', 'guerrillamail.com', 'temp-mail.org', 'throwam.com',
    'fakeinbox.com', 'yopmail.com', 'sharklasers.com', 'guerrillamailblock.com',
    'trashmail.com', 'maildrop.cc', 'dispostable.com', 'spamgourmet.com',
    'tempmail.com', 'getairmail.com', 'discard.email', 'mailnull.com',
}

# Legitimate-looking domains that are frequently spoofed
SPOOFED_BRAND_PATTERNS = [
    r'(?i)(paypa1|paypаl|pay-pal)',          # PayPal
    r'(?i)(micros0ft|micrоsoft|micr0soft)',   # Microsoft
    r'(?i)(app1e|аpple|appl3)',               # Apple
    r'(?i)(goog1e|goоgle|g00gle)',            # Google
    r'(?i)(amaz0n|аmazon|amаzon)',            # Amazon
    r'(?i)(netfl1x|netfliх)',                 # Netflix
    r'(?i)(faceb00k|facebооk)',               # Facebook
    r'(?i)(bankofamer1ca|ba nkofamerica)',     # Bank of America
    r'(?i)(we11sfargo|wellsfarg0)',           # Wells Fargo
]

# Unicode homoglyph mapping — maps confusable chars back to ASCII
HOMOGLYPH_MAP = str.maketrans({
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',  # Cyrillic
    'ο': 'o', 'ρ': 'p', 'ν': 'v', 'κ': 'k',                         # Greek
    '０': '0', '１': '1', '２': '2', '３': '3', '４': '4',          # Fullwidth digits
    '５': '5', '６': '6', '７': '7', '８': '8', '９': '9',
    '＠': '@', '．': '.', '－': '-',
})

# Zero-width / invisible characters
INVISIBLE_CHARS_PATTERN = re.compile(
    r'[\u200b\u200c\u200d\u200e\u200f\u00ad\ufeff\u2060\u2061\u2062\u2063]'
)

# Leet-speak substitutions for keyword matching
LEET_MAP = str.maketrans({
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
    '7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i',
})


# ──────────────────────────────────────────────────────────────────────────────
# SpamDetector
# ──────────────────────────────────────────────────────────────────────────────

class SpamDetector:
    """
    Multi-layer email spam classification engine.

    Usage:
        detector = SpamDetector()
        result   = detector.analyze(subject, body, sender_email)

    Result keys:
        is_spam       : bool
        spam_score    : float  0.0 – 1.0
        confidence    : str    "Very Low" … "Very High"
        reasons       : List[str]   human-readable findings
        keyword_hits  : List[str]
        url_count     : int
        layer_scores  : Dict[str, float]  per-layer breakdown
    """

    # Weights for each detection layer (used in final score assembly)
    LAYER_WEIGHTS = {
        'keyword':        1.0,
        'phishing':       1.0,
        'url':            0.9,
        'sender':         0.85,
        'obfuscation':    0.95,
        'text_stats':     0.75,
        'social_eng':     0.85,
        'structural':     0.80,
        'encoding':       0.90,
        'ml':             1.0,
    }

    def __init__(self, trusted_senders: set = None):
        self._kw_table = [(kw.lower(), w) for kw, w in WEIGHTED_KEYWORDS]
        self._trusted_senders: set = trusted_senders or set()

    # ── Public API ────────────────────────────────────────────────────────────

    def analyze(self, subject: str, body: str, sender_email: str = '') -> Dict[str, Any]:
        """
        Run the full detection pipeline and return a structured result dict.
        """
        # ── Pre-processing ────────────────────────────────────────────────────
        raw_subject = subject or ''
        raw_body    = body    or ''

        # Normalise for analysis (don't modify originals stored in DB)
        norm_subject = self._normalize(raw_subject)
        norm_body    = self._normalize(raw_body)
        full_text    = f"{norm_subject} {norm_body}"
        full_lower   = full_text.lower()

        reasons:       List[str]         = []
        layer_scores:  Dict[str, float]  = {}
        keyword_hits:  List[str]         = []

        # Trusted sender short-circuit (still log, but reduce aggressively)
        is_trusted = self._is_trusted(sender_email)

        # ── Layer 1: Keyword Analysis ─────────────────────────────────────────
        kw_score, kw_reasons, keyword_hits = self._check_keywords(full_lower)
        if kw_score > 0:
            layer_scores['keyword'] = kw_score
            reasons.extend(kw_reasons)

        # ── Layer 2: Phishing Pattern Analysis ───────────────────────────────
        ph_score, ph_reasons = self._check_phishing(full_lower, raw_body)
        if ph_score > 0:
            layer_scores['phishing'] = ph_score
            reasons.extend(ph_reasons)

        # ── Layer 3: URL Analysis ─────────────────────────────────────────────
        urls = re.findall(r'https?://[^\s<>"\']+', raw_body)
        url_score, url_reasons = self._check_urls(urls)
        layer_scores['url'] = url_score
        reasons.extend(url_reasons)

        # ── Layer 4: Sender Analysis ──────────────────────────────────────────
        sender_score, sender_reasons = self._check_sender(sender_email)
        if sender_score > 0:
            layer_scores['sender'] = sender_score
            reasons.extend(sender_reasons)

        # ── Layer 5: Obfuscation Detection ───────────────────────────────────
        obf_score, obf_reasons = self._check_obfuscation(raw_subject, raw_body)
        if obf_score > 0:
            layer_scores['obfuscation'] = obf_score
            reasons.extend(obf_reasons)

        # ── Layer 6: Text Statistics ──────────────────────────────────────────
        stat_score, stat_reasons = self._check_text_statistics(raw_subject, raw_body)
        if stat_score > 0:
            layer_scores['text_stats'] = stat_score
            reasons.extend(stat_reasons)

        # ── Layer 7: Social Engineering ───────────────────────────────────────
        se_score, se_reasons = self._check_social_engineering(full_lower)
        if se_score > 0:
            layer_scores['social_eng'] = se_score
            reasons.extend(se_reasons)

        # ── Layer 8: Structural Anomalies ─────────────────────────────────────
        str_score, str_reasons = self._check_structural(raw_subject, raw_body)
        if str_score > 0:
            layer_scores['structural'] = str_score
            reasons.extend(str_reasons)

        # ── Layer 9: Encoding / Script Anomalies ──────────────────────────────
        enc_score, enc_reasons = self._check_encoding(raw_subject, raw_body)
        if enc_score > 0:
            layer_scores['encoding'] = enc_score
            reasons.extend(enc_reasons)

        # ── Layer 10: ML Model ────────────────────────────────────────────────
        ml_score, ml_reason = self._ml_predict(norm_subject, norm_body)
        if ml_score > 0:
            layer_scores['ml'] = ml_score
            if ml_reason:
                reasons.append(ml_reason)

        # ── Aggregate ─────────────────────────────────────────────────────────
        final_score = self._aggregate(layer_scores)

        # Apply trusted-sender discount (max 60% reduction, floor at 0.05)
        if is_trusted and final_score > 0:
            final_score = max(0.05, final_score * 0.4)
            reasons.insert(0, "ℹ Trusted sender — score reduced")

        final_score = round(min(1.0, max(0.0, final_score)), 3)
        is_spam = final_score >= 0.50

        return {
            'is_spam':      is_spam,
            'spam_score':   final_score,
            'confidence':   self._confidence_label(final_score),
            'reasons':      reasons,
            'keyword_hits': keyword_hits,
            'url_count':    len(urls),
            'layer_scores': layer_scores,
        }

    # ── Layer Implementations ─────────────────────────────────────────────────

    def _check_keywords(self, text_lower: str) -> Tuple[float, List[str], List[str]]:
        """
        Weighted keyword scan.
        Also runs on leet-decoded variant to catch obfuscated keywords.
        """
        leet_text = text_lower.translate(LEET_MAP)
        hits: Dict[str, float] = {}

        for kw, weight in self._kw_table:
            if kw in text_lower or kw in leet_text:
                hits[kw] = weight

        if not hits:
            return 0.0, [], []

        # Score: weighted average of top-5 hits, capped
        top_weights = sorted(hits.values(), reverse=True)[:5]
        score = min(0.90, sum(top_weights) / max(len(top_weights), 1) * (1 + 0.1 * len(hits)))

        reasons = [
            f"Spam keyword match ({len(hits)} hit{'s' if len(hits)>1 else ''}): "
            f"{', '.join(list(hits.keys())[:4])}"
            + (" …" if len(hits) > 4 else "")
        ]
        return score, reasons, list(hits.keys())

    def _check_phishing(self, text_lower: str, raw_body: str) -> Tuple[float, List[str]]:
        """Regex-based phishing and social-engineering pattern scan."""
        matched: List[Tuple[str, float]] = []

        for pattern, weight in PHISHING_PATTERNS:
            if re.search(pattern, text_lower) or re.search(pattern, raw_body, re.IGNORECASE):
                # Extract a short description from the pattern for the reason string
                desc = re.sub(r'\(\?i\)', '', pattern).replace(r'\s+', ' ').replace(r'\b', '')
                desc = re.sub(r'[\(\)\[\]\^$\|\\]', '', desc)[:60]
                matched.append((desc.strip(), weight))

        if not matched:
            return 0.0, []

        # Use the single highest weight + bonus for multiple hits
        max_w = max(w for _, w in matched)
        bonus = min(0.15, (len(matched) - 1) * 0.05)
        score = min(0.95, max_w + bonus)

        reasons = [f'Phishing pattern detected: "{matched[0][0][:50]}"']
        if len(matched) > 1:
            reasons.append(f"{len(matched) - 1} additional phishing indicator(s) found")
        return score, reasons

    def _check_urls(self, urls: List[str]) -> Tuple[float, List[str]]:
        """Deep URL analysis."""
        reasons: List[str] = []
        score_parts: List[float] = []

        if not urls:
            return 0.0, []

        # Too many links
        if len(urls) > 5:
            score_parts.append(min(0.5, 0.05 * len(urls)))
            reasons.append(f"Excessive links in body ({len(urls)} URLs)")

        ip_urls, shortener_urls, homoglyph_urls, mismatched_urls = [], [], [], []

        for url in urls:
            parsed = self._safe_parse_url(url)
            if not parsed:
                continue
            netloc = parsed.netloc.lower()

            # IP-based URL
            if re.match(r'^\d{1,3}(\.\d{1,3}){3}(:\d+)?$', netloc):
                ip_urls.append(url)

            # URL shortener
            shortener_domains = {
                'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
                'is.gd', 'buff.ly', 'tiny.cc', 'rb.gy', 'cutt.ly',
                'shorturl.at', 'shorte.st', 'adf.ly', 'bc.vc',
            }
            if netloc in shortener_domains or netloc.startswith('bit.ly'):
                shortener_urls.append(netloc)

            # Homoglyph domain (Unicode chars in domain)
            if any(ord(c) > 127 for c in netloc):
                homoglyph_urls.append(netloc)

            # Punycode / IDN domain (xn-- prefix — often used for lookalike domains)
            if 'xn--' in netloc:
                homoglyph_urls.append(netloc)

            # Brand spoofing in domain
            for pattern in SPOOFED_BRAND_PATTERNS:
                if re.search(pattern, netloc):
                    mismatched_urls.append(netloc)
                    break

            # Misleading display text (href says one thing, text says another)
            # handled in structural check below

        if ip_urls:
            score_parts.append(0.80)
            reasons.append(f"Raw IP address URL(s) detected — highly suspicious")

        if shortener_urls:
            score_parts.append(0.55)
            reasons.append(f"URL shortener(s) used, obscuring destination: {', '.join(set(shortener_urls))}")

        if homoglyph_urls:
            score_parts.append(0.85)
            reasons.append(f"Unicode/IDN domain(s) that may impersonate trusted sites: {', '.join(set(homoglyph_urls)[:2])}")

        if mismatched_urls:
            score_parts.append(0.88)
            reasons.append(f"Domain spoofing detected (brand impersonation): {', '.join(set(mismatched_urls)[:2])}")

        # Deeply nested or excessively long URLs (obfuscation)
        long_urls = [u for u in urls if len(u) > 300]
        if long_urls:
            score_parts.append(0.50)
            reasons.append(f"Suspiciously long URL(s) detected ({len(long_urls)})")

        # URLs with many redirects encoded (multiple "http" in one URL)
        redirect_urls = [u for u in urls if u.lower().count('http') > 1]
        if redirect_urls:
            score_parts.append(0.65)
            reasons.append(f"Redirect chain encoded in URL(s) — common phishing technique")

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.95, score), 3), reasons

    def _check_sender(self, sender_email: str) -> Tuple[float, List[str]]:
        """Sender reputation and structural analysis."""
        if not sender_email or '@' not in sender_email:
            return 0.0, []

        reasons: List[str] = []
        score_parts: List[float] = []

        local, _, domain = sender_email.lower().rpartition('@')
        domain = domain.strip()

        # Disposable / throwaway email services
        if domain in SUSPICIOUS_SENDER_DOMAINS:
            score_parts.append(0.80)
            reasons.append(f"Sender uses known disposable/throwaway email domain ({domain})")

        # Numeric-heavy local part (e.g. user1234567@…)
        digit_ratio = sum(c.isdigit() for c in local) / max(len(local), 1)
        if digit_ratio > 0.5 and len(local) > 6:
            score_parts.append(0.45)
            reasons.append(f"Sender address has high numeric ratio in local part ({digit_ratio:.0%})")

        # Very long random-looking local part (generated address)
        if len(local) > 30 and re.match(r'^[a-z0-9]{30,}$', local):
            score_parts.append(0.55)
            reasons.append("Sender address looks auto-generated (long random string)")

        # Brand spoofing in sender domain
        for pattern in SPOOFED_BRAND_PATTERNS:
            if re.search(pattern, domain):
                score_parts.append(0.90)
                reasons.append(f"Sender domain appears to impersonate a trusted brand ({domain})")
                break

        # Subdomain depth anomaly (e.g. secure.login.paypal.evil.com)
        subdomain_count = domain.count('.')
        if subdomain_count >= 3:
            score_parts.append(0.55)
            reasons.append(f"Deeply nested sender subdomain — possible spoofing ({domain})")

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.95, score), 3), reasons

    def _check_obfuscation(self, subject: str, body: str) -> Tuple[float, List[str]]:
        """
        Detect obfuscation techniques used to bypass keyword filters:
        - Zero-width / invisible characters
        - Unicode homoglyphs
        - Leet-speak
        - HTML comment injection
        - Excessive word-splitting punctuation
        """
        reasons: List[str] = []
        score_parts: List[float] = []
        full = subject + ' ' + body

        # Invisible characters
        invisible_hits = INVISIBLE_CHARS_PATTERN.findall(full)
        if invisible_hits:
            score_parts.append(0.85)
            reasons.append(f"Invisible/zero-width characters detected ({len(invisible_hits)}) — filter evasion technique")

        # HTML comment injection (<!-- --> to break keywords)
        html_comments = re.findall(r'<!--.*?-->', full, re.DOTALL)
        if html_comments:
            score_parts.append(0.80)
            reasons.append(f"HTML comment injection detected ({len(html_comments)}) — used to break keyword matching")

        # Unicode homoglyphs (non-ASCII letters in subject/body that map to ASCII)
        non_ascii_letters = [c for c in full if ord(c) > 127 and unicodedata.category(c).startswith('L')]
        if len(non_ascii_letters) > 3:
            # Check if the normalised version is meaningfully different
            normalised = full.translate(HOMOGLYPH_MAP)
            if normalised != full:
                score_parts.append(0.75)
                reasons.append(f"Unicode homoglyphs detected — characters that look like ASCII but aren't")

        # Excessive inter-character punctuation (s.p.a.m, f*r*e*e)
        dotted_words = re.findall(r'\b\w(?:[.\-*_|]\w){3,}\b', full)
        if dotted_words:
            score_parts.append(0.65)
            reasons.append(f"Obfuscated words using punctuation separators: {', '.join(dotted_words[:3])}")

        # Leet-speak keywords (check if de-leeted text hits keywords)
        leet_decoded = full.lower().translate(LEET_MAP)
        leet_hits = [kw for kw, _ in self._kw_table if kw in leet_decoded and kw not in full.lower()]
        if leet_hits:
            score_parts.append(0.70)
            reasons.append(f"Leet-speak obfuscation of spam keywords: {', '.join(leet_hits[:3])}")

        # Right-to-left override (U+202E) — used to reverse text
        if '\u202e' in full or '\u202d' in full:
            score_parts.append(0.90)
            reasons.append("Right-to-left override character detected — text direction manipulation")

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.95, score), 3), reasons

    def _check_text_statistics(self, subject: str, body: str) -> Tuple[float, List[str]]:
        """Statistical text features: caps, exclamations, entropy, repetition."""
        reasons: List[str] = []
        score_parts: List[float] = []
        full = subject + ' ' + body

        # Caps ratio
        letters = [c for c in full if c.isalpha()]
        if letters:
            caps_ratio = sum(1 for c in full if c.isupper()) / len(letters)
            if caps_ratio > 0.6:
                score_parts.append(0.60)
                reasons.append(f"Extremely high capitalisation ({caps_ratio:.0%}) — aggressive marketing style")
            elif caps_ratio > 0.35:
                score_parts.append(0.30)
                reasons.append(f"Excessive capitalisation ({caps_ratio:.0%})")

        # Exclamation marks
        excl = full.count('!')
        if excl > 8:
            score_parts.append(min(0.55, 0.05 * excl))
            reasons.append(f"Very excessive exclamation marks ({excl})")
        elif excl > 3:
            score_parts.append(min(0.25, 0.04 * excl))
            reasons.append(f"Excessive exclamation marks ({excl})")

        # Dollar signs (not the same as monetary patterns — raw $ spam)
        dollar_count = full.count('$')
        if dollar_count > 3:
            score_parts.append(min(0.35, 0.06 * dollar_count))
            reasons.append(f"Excessive '$' symbols ({dollar_count})")

        # Word repetition (spammers repeat key phrases)
        words = re.findall(r'\b[a-z]{4,}\b', full.lower())
        if words:
            word_counts = Counter(words)
            most_common_word, most_common_count = word_counts.most_common(1)[0]
            repetition_ratio = most_common_count / len(words)
            if most_common_count > 5 and repetition_ratio > 0.15:
                score_parts.append(0.35)
                reasons.append(f'Repetitive word usage — "{most_common_word}" repeated {most_common_count}x')

        # Very low entropy body (template-filled spam)
        if body and len(body) > 100:
            entropy = self._shannon_entropy(body)
            if entropy < 2.5:
                score_parts.append(0.40)
                reasons.append(f"Very low text entropy ({entropy:.2f} bits) — suggests template/generated content")

        # Subject line anomalies
        if not subject or len(subject.strip()) < 3:
            score_parts.append(0.15)
            reasons.append("Subject line missing or too short")
        elif len(subject) > 120:
            score_parts.append(0.25)
            reasons.append(f"Unusually long subject line ({len(subject)} chars)")

        # All-caps subject
        subj_letters = [c for c in subject if c.isalpha()]
        if subj_letters and all(c.isupper() for c in subj_letters) and len(subj_letters) > 5:
            score_parts.append(0.35)
            reasons.append("Subject line is entirely uppercase")

        # Question marks abuse
        question_count = full.count('?')
        if question_count > 6:
            score_parts.append(0.25)
            reasons.append(f"Excessive question marks ({question_count})")

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.90, score), 3), reasons

    def _check_social_engineering(self, text_lower: str) -> Tuple[float, List[str]]:
        """
        Detect specific social-engineering tactics:
        - Artificial scarcity
        - Authority impersonation
        - Fear / threat language
        - Reciprocity bait
        - Flattery / personalisation tricks
        """
        reasons: List[str] = []
        score_parts: List[float] = []

        # Scarcity signals
        scarcity_patterns = [
            r'\bonly\s+\d+\s+(left|remaining|spots?|seats?|units?|copies)\b',
            r'\blimited\s+(supply|stock|availability|offer|time)\b',
            r'\b(first|next)\s+\d+\s+(people|customers?|callers?|respondents?)\b',
            r'\bwhile\s+(supplies?|stock|they)\s+last\b',
        ]
        for p in scarcity_patterns:
            if re.search(p, text_lower):
                score_parts.append(0.45)
                reasons.append("Artificial scarcity tactics detected")
                break

        # Authority impersonation
        authority_patterns = [
            r'\b(irs|fbi|cia|interpol|dea|sec|fdic|federal\s+(reserve|bureau|trade\s+commission))\b',
            r'\b(police|sheriff|court|judge|attorney\s+general|government)\s+(notice|order|warning|alert)\b',
            r'\b(microsoft|apple|google|amazon|paypal|bank)\s+(security|support|team|account)\b',
            r'\bofficial\s+(notice|warning|alert|communication)\b',
        ]
        for p in authority_patterns:
            if re.search(p, text_lower):
                score_parts.append(0.60)
                reasons.append("Authority impersonation language detected")
                break

        # Fear / threat language
        fear_patterns = [
            r'\b(legal\s+action|lawsuit|sue|prosecute|arrest|warrant)\b',
            r'\b(account\s+(will\s+be\s+|has\s+been\s+)?(deleted|terminated|closed|suspended|blocked))\b',
            r'\b(fail(ure|ed)?\s+to\s+(respond|comply|act))\b',
            r'\b(virus|malware|hacked?|infected|compromised)\s+(your\s+)?(computer|device|account|system)\b',
        ]
        for p in fear_patterns:
            if re.search(p, text_lower):
                score_parts.append(0.55)
                reasons.append("Fear/threat language used to pressure recipient")
                break

        # Reciprocity bait ("I'll share 40% with you")
        reciprocity_patterns = [
            r'\bshare\s+\d+\s*%\s+(with\s+you|of\s+the\s+(proceeds|funds|money))\b',
            r'\b(split|divide)\s+.{0,15}(profit|money|funds|proceeds)\b',
            r'\bask\s+(for\s+)?(nothing|no\s+(money|payment|fee))\s+in\s+return\b',
        ]
        for p in reciprocity_patterns:
            if re.search(p, text_lower):
                score_parts.append(0.70)
                reasons.append("Reciprocity bait detected — offer of money split or reward")
                break

        # Excessive personalisation tricks ("You have been specially selected")
        personal_patterns = [
            r'\b(specially|personally|specifically|exclusively)\s+(selected|chosen|picked|invited)\b',
            r'\byou\s+(are\s+)?(one\s+of\s+)?(a\s+)?(few|special|lucky|fortunate|rare)\b',
        ]
        for p in personal_patterns:
            if re.search(p, text_lower):
                score_parts.append(0.55)
                reasons.append("False personalisation / flattery tactic detected")
                break

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.92, score), 3), reasons

    def _check_structural(self, subject: str, body: str) -> Tuple[float, List[str]]:
        """
        Detect structural red flags:
        - Subject/body topic mismatch (very basic heuristic)
        - Image-only body (no text, just img tags)
        - Excessive blank lines (padding to push content below fold)
        - Reply-to mismatch indicators
        - Very short body with a single link
        """
        reasons: List[str] = []
        score_parts: List[float] = []

        # Image-only body (classic spam technique — text in image)
        has_img = bool(re.search(r'<\s*img\b', body, re.IGNORECASE))
        text_content = re.sub(r'<[^>]+>', '', body).strip()
        if has_img and len(text_content) < 50:
            score_parts.append(0.70)
            reasons.append("Image-only email body — text content hidden inside image (common spam tactic)")

        # Excessive blank lines / whitespace padding
        blank_line_count = len(re.findall(r'\n\s*\n', body))
        if blank_line_count > 15:
            score_parts.append(0.35)
            reasons.append(f"Excessive blank lines ({blank_line_count}) — padding to obscure content")

        # Very short body with a single external link
        urls_in_body = re.findall(r'https?://\S+', body)
        word_count   = len(re.findall(r'\b\w+\b', body))
        if len(urls_in_body) == 1 and word_count < 20:
            score_parts.append(0.55)
            reasons.append("Minimal body text with single URL — common click-bait structure")

        # Subject references money/prize but body has no context
        subject_lower = subject.lower()
        body_lower    = body.lower()
        money_in_subject = bool(re.search(r'(free|win|prize|money|reward|gift|\$)', subject_lower))
        money_in_body    = bool(re.search(r'(free|win|prize|money|reward|gift|\$)', body_lower))
        if money_in_subject and not money_in_body and len(body_lower) > 100:
            score_parts.append(0.40)
            reasons.append("Subject promises reward/prize but body doesn't mention it — bait-and-switch indicator")

        # Misleading anchor text (text says one domain, href says another)
        anchors = re.findall(r'<a\b[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', body, re.IGNORECASE | re.DOTALL)
        for href, link_text in anchors:
            text_domain = re.search(r'(?:https?://)?([a-z0-9.\-]+\.[a-z]{2,})', link_text.lower())
            href_domain = re.search(r'https?://([a-z0-9.\-]+)', href.lower())
            if text_domain and href_domain:
                td = text_domain.group(1).lstrip('www.')
                hd = href_domain.group(1).lstrip('www.')
                if td != hd and len(td) > 4:
                    score_parts.append(0.80)
                    reasons.append(f"Misleading hyperlink: display text shows '{td}' but links to '{hd}'")
                    break

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.92, score), 3), reasons

    def _check_encoding(self, subject: str, body: str) -> Tuple[float, List[str]]:
        """Detect encoding and script anomalies."""
        reasons: List[str] = []
        score_parts: List[float] = []
        full = subject + ' ' + body

        # Mixed script detection (Latin + Cyrillic in the same word)
        for word in re.findall(r'\b\S{3,}\b', full):
            has_latin   = any('LATIN' in unicodedata.name(c, '') for c in word if c.isalpha())
            has_cyrillic = any('CYRILLIC' in unicodedata.name(c, '') for c in word if c.isalpha())
            has_greek   = any('GREEK' in unicodedata.name(c, '') for c in word if c.isalpha())
            if sum([has_latin, has_cyrillic, has_greek]) >= 2:
                score_parts.append(0.80)
                reasons.append(f"Mixed Unicode scripts within a word — homoglyph spoofing attack")
                break

        # Excessive non-ASCII characters in a supposedly English email
        total_chars   = len(full.replace(' ', ''))
        non_ascii     = sum(1 for c in full if ord(c) > 127)
        if total_chars > 50 and (non_ascii / total_chars) > 0.25:
            score_parts.append(0.50)
            reasons.append(f"High proportion of non-ASCII characters ({non_ascii/total_chars:.0%}) — possible encoding obfuscation")

        # HTML entities used for keyword obfuscation (&#102;&#114;&#101;&#101; = "free")
        html_entities = re.findall(r'&#\d+;|&#x[0-9a-f]+;', full, re.IGNORECASE)
        if len(html_entities) > 5:
            score_parts.append(0.65)
            reasons.append(f"Excessive HTML character entities ({len(html_entities)}) — keyword obfuscation technique")

        # Base64 blobs outside of legitimate attachment context
        base64_blobs = re.findall(r'[A-Za-z0-9+/]{60,}={0,2}', full)
        if base64_blobs:
            score_parts.append(0.60)
            reasons.append("Inline base64-encoded blob detected — possible payload obfuscation")

        if not score_parts:
            return 0.0, []

        score = 1 - math.prod(1 - s for s in score_parts)
        return round(min(0.90, score), 3), reasons

    # ── ML Integration Point ──────────────────────────────────────────────────

    def _ml_predict(self, subject: str, body: str) -> Tuple[float, str]:
        """
        ┌─────────────────────────────────────────────────────────────────┐
        │  DROP YOUR TRAINED ML MODEL HERE                                │
        │                                                                 │
        │  scikit-learn example:                                          │
        │  ─────────────────────                                          │
        │  import pickle                                                  │
        │  model     = pickle.load(open('spam_model.pkl','rb'))           │
        │  vectorizer = pickle.load(open('vectorizer.pkl','rb'))          │
        │  text      = f"{subject} {body}"                               │
        │  features  = vectorizer.transform([text])                       │
        │  prob      = model.predict_proba(features)[0][1]               │
        │  return prob, f"ML model spam probability: {prob:.0%}"         │
        │                                                                 │
        │  HuggingFace example:                                           │
        │  ──────────────────────                                         │
        │  from transformers import pipeline                              │
        │  classifier = pipeline('text-classification',                   │
        │               model='mrm8488/bert-tiny-finetuned-sms-spam')    │
        │  result = classifier(f"{subject} {body}")[0]                   │
        │  prob   = result['score'] if result['label']=='spam' else 0    │
        │  return prob, f"Transformer model: {prob:.0%} spam"            │
        └─────────────────────────────────────────────────────────────────┘
        """
        return 0.0, ""

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _normalize(self, text: str) -> str:
        """
        Normalise text for analysis:
        - Strip HTML tags
        - Collapse homoglyphs
        - Remove zero-width chars
        - Decode common HTML entities
        - Normalise whitespace
        """
        # HTML entity decode (basic)
        text = re.sub(r'&amp;',  '&', text)
        text = re.sub(r'&lt;',   '<', text)
        text = re.sub(r'&gt;',   '>', text)
        text = re.sub(r'&nbsp;', ' ', text)
        text = re.sub(r'&#(\d+);', lambda m: chr(int(m.group(1))), text)
        text = re.sub(r'&#x([0-9a-f]+);', lambda m: chr(int(m.group(1), 16)), text, flags=re.I)
        # Strip HTML
        text = re.sub(r'<[^>]+>', ' ', text)
        # Remove invisible chars
        text = INVISIBLE_CHARS_PATTERN.sub('', text)
        # Homoglyphs → ASCII
        text = text.translate(HOMOGLYPH_MAP)
        # Collapse whitespace
        text = re.sub(r'\s+', ' ', text).strip()
        return text

    def _aggregate(self, layer_scores: Dict[str, float]) -> float:
        """
        Combine per-layer scores using weighted product formula
        (diminishing returns — prevents over-inflation from many weak signals).
        """
        if not layer_scores:
            return 0.0
        complements = []
        for layer, score in layer_scores.items():
            w = self.LAYER_WEIGHTS.get(layer, 1.0)
            # Weight modulates how much this layer can contribute
            complements.append(1 - (score * w))
        raw = 1 - math.prod(complements)
        return min(1.0, raw)

    def _shannon_entropy(self, text: str) -> float:
        """Shannon entropy in bits per character."""
        if not text:
            return 0.0
        freq = Counter(text)
        n    = len(text)
        return -sum((c / n) * math.log2(c / n) for c in freq.values())

    def _safe_parse_url(self, url: str):
        """Parse URL safely, returning None on failure."""
        try:
            return urllib.parse.urlparse(url)
        except Exception:
            return None

    def _is_trusted(self, sender_email: str) -> bool:
        """Check if sender is in the trusted allowlist."""
        if not sender_email:
            return False
        return sender_email.lower() in self._trusted_senders

    def _confidence_label(self, score: float) -> str:
        if score >= 0.85: return 'Very High'
        if score >= 0.65: return 'High'
        if score >= 0.45: return 'Medium'
        if score >= 0.25: return 'Low'
        return 'Very Low'

    # ── Admin helpers ─────────────────────────────────────────────────────────

    def add_trusted_sender(self, email: str):
        self._trusted_senders.add(email.lower())

    def remove_trusted_sender(self, email: str):
        self._trusted_senders.discard(email.lower())