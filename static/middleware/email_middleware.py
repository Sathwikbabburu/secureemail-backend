"""
Email Protection Middleware
Intercepts, analyzes, and enriches email before delivery.
"""

from .spam_detector import SpamDetector
from datetime import datetime
import hashlib


class EmailMiddleware:
    """
    Middleware pipeline for email security:
    1. Spam Detection
    2. Content Sanitization  
    3. Rate Limiting (per-user)
    4. Audit Logging
    """

    def __init__(self, spam_detector: SpamDetector):
        self.spam_detector = spam_detector
        self._rate_limits = {}  # {email: [timestamp, ...]}
        self._audit_log = []

    def process_outgoing(self, subject: str, body: str, sender_email: str) -> dict:
        """
        Full middleware pipeline for outgoing emails.
        Returns analysis result.
        """
        # 1. Rate limit check
        rate_ok, rate_msg = self._check_rate_limit(sender_email)
        if not rate_ok:
            return {
                'is_spam': True,
                'spam_score': 1.0,
                'confidence': 'Very High',
                'reasons': [rate_msg],
                'blocked': True
            }

        # 2. Content sanitization
        clean_subject = self._sanitize(subject)
        clean_body = self._sanitize(body)

        # 3. Spam analysis
        analysis = self.spam_detector.analyze(clean_subject, clean_body, sender_email)

        # 4. Audit log
        self._log_email(sender_email, subject, analysis)

        return analysis

    def _check_rate_limit(self, email: str, max_per_minute: int = 10) -> tuple:
        """Simple in-memory rate limiter."""
        now = datetime.now().timestamp()
        window = 60  # 1 minute

        if email not in self._rate_limits:
            self._rate_limits[email] = []

        # Clean old entries
        self._rate_limits[email] = [t for t in self._rate_limits[email] if now - t < window]

        if len(self._rate_limits[email]) >= max_per_minute:
            return False, f"Rate limit exceeded: {max_per_minute} emails per minute"

        self._rate_limits[email].append(now)
        return True, "OK"

    def _sanitize(self, text: str) -> str:
        """Basic XSS and injection sanitization."""
        import re
        # Remove HTML tags
        text = re.sub(r'<[^>]+>', '', text)
        # Remove null bytes
        text = text.replace('\x00', '')
        return text.strip()

    def _log_email(self, sender: str, subject: str, analysis: dict):
        """Audit log entry."""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'sender': sender,
            'subject_hash': hashlib.sha256(subject.encode()).hexdigest()[:16],
            'is_spam': analysis['is_spam'],
            'spam_score': analysis['spam_score'],
        }
        self._audit_log.append(entry)
        # Keep last 1000 entries in memory
        if len(self._audit_log) > 1000:
            self._audit_log = self._audit_log[-1000:]

    def get_audit_log(self) -> list:
        return self._audit_log.copy()