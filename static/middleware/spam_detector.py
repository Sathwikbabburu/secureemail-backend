"""
Spam Detection Model
Uses rule-based + ML-inspired heuristics to detect spam emails.
Replace the `_ml_predict` method with your actual trained model.
"""

import re
import math
from typing import Tuple, List


class SpamDetector:
    """
    Email Spam Detection Engine
    
    Integrates multiple detection strategies:
    1. Keyword/pattern matching
    2. URL/link analysis
    3. Sender behavior heuristics
    4. Text statistical features
    5. [Plug-in] Your ML model
    """

    SPAM_KEYWORDS = [
        # Financial scams
        'free money', 'win a prize', 'you have won', 'lottery winner',
        'claim your prize', 'million dollars', 'bank transfer', 'wire transfer',
        'nigerian prince', 'inheritance', 'unclaimed funds',
        # Urgency patterns
        'act now', 'limited time', 'expires soon', 'urgent', 'immediate action',
        'respond immediately', 'don\'t delay', 'last chance', 'final notice',
        # Phishing indicators
        'verify your account', 'confirm your identity', 'update your information',
        'account suspended', 'click here to login', 'your account has been',
        'password expired', 'security alert', 'unauthorized access',
        # Promotions
        'make money fast', 'work from home', 'earn extra income',
        'get rich quick', 'no experience needed', 'guaranteed income',
        # Medical spam
        'lose weight fast', 'diet pills', 'miracle cure', 'no prescription needed',
        'cheap medication', 'online pharmacy',
        # Adult spam
        'hot singles', 'meet local', 'dating site',
    ]

    PHISHING_PATTERNS = [
        r'(?i)click\s+here\s+to\s+(verify|confirm|update|login)',
        r'(?i)your\s+(account|password|card)\s+(has\s+been\s+)?(suspended|compromised|expired)',
        r'(?i)dear\s+(valued\s+)?(customer|user|member|client)',
        r'(?i)(enter|provide|confirm)\s+your\s+(credit\s+card|ssn|social\s+security|bank)',
        r'(?i)http[s]?://(?:\d{1,3}\.){3}\d{1,3}',  # IP-based URLs (suspicious)
        r'(?i)(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly)/',  # URL shorteners
    ]

    EXCESSIVE_CAPS_THRESHOLD = 0.4
    EXCESSIVE_EXCLAMATION_THRESHOLD = 3
    MAX_URLS = 5

    def __init__(self):
        self.spam_keywords_lower = [kw.lower() for kw in self.SPAM_KEYWORDS]

    def analyze(self, subject: str, body: str, sender_email: str = '') -> dict:
        """
        Full spam analysis pipeline.
        Returns detailed analysis with score, label, and reasons.
        """
        full_text = f"{subject} {body}".lower()
        reasons = []
        score_components = []

        # ── 1. Keyword Analysis ──────────────────────────────────────────────
        keyword_hits = [kw for kw in self.spam_keywords_lower if kw in full_text]
        if keyword_hits:
            keyword_score = min(0.6, len(keyword_hits) * 0.15)
            score_components.append(keyword_score)
            reasons.append(f"Contains {len(keyword_hits)} spam keyword(s): {', '.join(keyword_hits[:3])}")

        # ── 2. Phishing Pattern Analysis ──────────────────────────────────────
        phishing_hits = []
        for pattern in self.PHISHING_PATTERNS:
            if re.search(pattern, full_text):
                phishing_hits.append(pattern)
        if phishing_hits:
            score_components.append(0.5)
            reasons.append(f"Detected {len(phishing_hits)} phishing pattern(s)")

        # ── 3. Caps Lock Analysis ─────────────────────────────────────────────
        letters = [c for c in full_text if c.isalpha()]
        if letters:
            caps_ratio = sum(1 for c in (subject + body) if c.isupper()) / len(letters)
            if caps_ratio > self.EXCESSIVE_CAPS_THRESHOLD:
                score_components.append(0.2)
                reasons.append(f"Excessive capitalization ({caps_ratio:.0%} of text)")

        # ── 4. Exclamation Mark Analysis ──────────────────────────────────────
        exclamation_count = full_text.count('!')
        if exclamation_count > self.EXCESSIVE_EXCLAMATION_THRESHOLD:
            score_components.append(min(0.2, exclamation_count * 0.03))
            reasons.append(f"Excessive exclamation marks ({exclamation_count})")

        # ── 5. URL Analysis ───────────────────────────────────────────────────
        urls = re.findall(r'https?://\S+', body)
        if len(urls) > self.MAX_URLS:
            score_components.append(0.25)
            reasons.append(f"Too many URLs ({len(urls)})")

        # Suspicious URL patterns
        suspicious_urls = [u for u in urls if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', u)]
        if suspicious_urls:
            score_components.append(0.3)
            reasons.append(f"IP-based URLs detected (highly suspicious)")

        # ── 6. Short/Suspicious Subject ──────────────────────────────────────
        if len(subject.strip()) < 3:
            score_components.append(0.1)
            reasons.append("Subject line is too short or empty")

        # ── 7. Currency/Amount Patterns ───────────────────────────────────────
        money_patterns = re.findall(r'\$[\d,]+|\d+\s*(?:dollars?|million|billion)', full_text)
        if len(money_patterns) >= 2:
            score_components.append(0.2)
            reasons.append(f"Multiple monetary references ({len(money_patterns)})")

        # ── 8. ML Model Integration Point ─────────────────────────────────────
        ml_score, ml_reason = self._ml_predict(subject, body)
        if ml_score > 0:
            score_components.append(ml_score)
            if ml_reason:
                reasons.append(ml_reason)

        # ── Aggregate Score ───────────────────────────────────────────────────
        if score_components:
            # Combine scores with diminishing returns
            final_score = 1 - math.prod(1 - s for s in score_components)
        else:
            final_score = 0.0

        final_score = round(min(1.0, final_score), 3)
        is_spam = final_score >= 0.5

        return {
            'is_spam': is_spam,
            'spam_score': final_score,
            'confidence': self._confidence_label(final_score),
            'reasons': reasons,
            'keyword_hits': keyword_hits,
            'url_count': len(urls),
        }

    def _ml_predict(self, subject: str, body: str) -> Tuple[float, str]:
        """
        ┌─────────────────────────────────────────────────────────────┐
        │  PLUG IN YOUR ML MODEL HERE                                 │
        │                                                             │
        │  Replace this method with your trained model inference.     │
        │  Example with scikit-learn:                                 │
        │                                                             │
        │  import pickle                                              │
        │  model = pickle.load(open('spam_model.pkl', 'rb'))         │
        │  vectorizer = pickle.load(open('vectorizer.pkl', 'rb'))    │
        │                                                             │
        │  text = f"{subject} {body}"                                │
        │  features = vectorizer.transform([text])                   │
        │  prob = model.predict_proba(features)[0][1]  # spam prob   │
        │  return prob, f"ML model confidence: {prob:.0%}"           │
        └─────────────────────────────────────────────────────────────┘
        
        Returns: (score: float 0-1, reason: str)
        """
        # Default: no ML model loaded (returns 0, no contribution)
        return 0.0, ""

    def _confidence_label(self, score: float) -> str:
        if score >= 0.8:
            return 'Very High'
        elif score >= 0.6:
            return 'High'
        elif score >= 0.4:
            return 'Medium'
        elif score >= 0.2:
            return 'Low'
        else:
            return 'Very Low'