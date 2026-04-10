"""
Email Protection Middleware — Enhanced Pipeline
================================================
Pipeline stages:
  1. Input validation & normalisation
  2. Rate limiting (per-sender, sliding window, burst detection)
  3. Content sanitisation (XSS, injection, null-byte, CRLF)
  4. Attachment screening (MIME type validation, extension checks)
  5. Spam / phishing analysis (SpamDetector)
  6. Disposition (block / quarantine / warn / pass)
  7. Structured audit logging
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections import deque
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Optional, Tuple

from .spam_detector import SpamDetector


# ──────────────────────────────────────────────────────────────────────────────
# Constants
# ──────────────────────────────────────────────────────────────────────────────

# MIME types that are outright blocked as attachments (executables / scripts)
BLOCKED_MIME_TYPES: set = {
    'application/x-msdownload',
    'application/x-msdos-program',
    'application/x-sh',
    'application/x-csh',
    'application/x-perl',
    'application/x-python',
    'application/x-bat',
    'application/x-executable',
    'application/vnd.microsoft.portable-executable',
    'application/x-dosexec',
    'text/x-shellscript',
}

# File extensions that are blocked regardless of declared MIME type
BLOCKED_EXTENSIONS: set = {
    '.exe', '.com', '.bat', '.cmd', '.sh', '.ps1', '.psm1', '.psd1',
    '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.msc', '.msi',
    '.msp', '.mst', '.scr', '.pif', '.hta', '.cpl', '.reg', '.inf',
    '.lnk', '.jar', '.apk', '.app', '.ipa', '.dmg', '.pkg', '.deb',
    '.rpm', '.run', '.bin', '.elf',
}

# Maximum content lengths to prevent DoS via huge payloads
MAX_SUBJECT_LEN  = 998   # RFC 5322 limit
MAX_BODY_LEN     = 10 * 1024 * 1024  # 10 MB

# Rate limit tiers
RATE_LIMIT_TIERS = {
    'normal': {'window_sec': 60,  'max_emails': 10,  'burst_window': 5,  'burst_max': 4},
    'strict': {'window_sec': 60,  'max_emails': 3,   'burst_window': 5,  'burst_max': 2},
}

# Disposition levels
DISPOSITION_BLOCK      = 'block'       # Email will not be stored
DISPOSITION_QUARANTINE = 'quarantine'  # Stored but marked spam, no delivery notification
DISPOSITION_WARN       = 'warn'        # Delivered but flagged with warning
DISPOSITION_PASS       = 'pass'        # Clean email, deliver normally


# ──────────────────────────────────────────────────────────────────────────────
# EmailMiddleware
# ──────────────────────────────────────────────────────────────────────────────

class EmailMiddleware:
    """
    Full middleware pipeline for outgoing email security.

    Usage:
        middleware = EmailMiddleware(spam_detector)
        result     = middleware.process_outgoing(subject, body, sender_email, attachments)

    Result keys:
        is_spam       : bool
        spam_score    : float
        confidence    : str
        reasons       : List[str]
        disposition   : str   ('block' | 'quarantine' | 'warn' | 'pass')
        blocked       : bool
        sanitised     : bool   (True if content was modified)
        stage_results : Dict   per-stage details
    """

    def __init__(
        self,
        spam_detector: SpamDetector,
        rate_tier: str = 'normal',
        strict_senders: Optional[set] = None,
    ):
        self.spam_detector   = spam_detector
        self.rate_tier       = rate_tier
        self._strict_senders = strict_senders or set()

        # {email: deque of timestamps}
        self._rate_buckets: Dict[str, Deque[float]] = {}

        # Persistent audit log (ring buffer, last 5000 entries)
        self._audit_log: Deque[dict] = deque(maxlen=5000)

        # Per-sender violation history: {email: violation_count}
        self._violations: Dict[str, int] = {}

    # ── Public API ────────────────────────────────────────────────────────────

    def process_outgoing(
        self,
        subject:      str,
        body:         str,
        sender_email: str,
        attachments:  Optional[List[dict]] = None,
    ) -> dict:
        """
        Execute the full middleware pipeline.

        Parameters
        ----------
        subject       : Email subject line
        body          : Email body (plain text or HTML)
        sender_email  : Sender's email address
        attachments   : Optional list of {filename, mime_type, size_bytes}

        Returns
        -------
        dict with keys: is_spam, spam_score, confidence, reasons,
                        disposition, blocked, sanitised, stage_results
        """
        stage_results: Dict[str, dict] = {}
        reasons:       List[str]       = []
        attachments    = attachments or []

        # ── Stage 1: Input Validation ─────────────────────────────────────────
        valid, val_reasons = self._validate_inputs(subject, body, sender_email)
        stage_results['validation'] = {'passed': valid, 'reasons': val_reasons}
        if not valid:
            result = self._block_result(val_reasons)
            self._record_violation(sender_email)
            self._audit(sender_email, subject, result, 'validation_failure')
            return result

        # ── Stage 2: Rate Limiting ────────────────────────────────────────────
        tier = 'strict' if sender_email in self._strict_senders else self.rate_tier
        rate_ok, rate_reasons = self._check_rate_limit(sender_email, tier)
        stage_results['rate_limit'] = {'passed': rate_ok, 'reasons': rate_reasons}
        if not rate_ok:
            result = self._block_result(rate_reasons)
            self._record_violation(sender_email)
            self._audit(sender_email, subject, result, 'rate_limit_exceeded')
            return result

        # ── Stage 3: Content Sanitisation ────────────────────────────────────
        clean_subject, clean_body, sanitised, san_reasons = self._sanitise(subject, body)
        stage_results['sanitisation'] = {'sanitised': sanitised, 'changes': san_reasons}

        # ── Stage 4: Attachment Screening ─────────────────────────────────────
        att_ok, att_reasons = self._screen_attachments(attachments)
        stage_results['attachments'] = {'passed': att_ok, 'reasons': att_reasons}
        if not att_ok:
            result = self._block_result(att_reasons)
            self._record_violation(sender_email)
            self._audit(sender_email, subject, result, 'attachment_blocked')
            return result

        # ── Stage 5: Spam / Phishing Analysis ────────────────────────────────
        analysis = self.spam_detector.analyze(clean_subject, clean_body, sender_email)
        stage_results['spam_analysis'] = analysis
        reasons.extend(analysis.get('reasons', []))

        # ── Stage 6: Disposition Decision ─────────────────────────────────────
        disposition = self._decide_disposition(
            analysis['spam_score'],
            analysis['is_spam'],
            sanitised,
        )
        stage_results['disposition'] = disposition

        # Escalate to strict tier if sender keeps triggering spam
        if analysis['is_spam']:
            self._record_violation(sender_email)
            violations = self._violations.get(sender_email, 0)
            if violations >= 3:
                self._strict_senders.add(sender_email)

        # ── Stage 7: Audit ────────────────────────────────────────────────────
        self._audit(sender_email, subject, analysis, disposition, sanitised)

        # ── Build result ──────────────────────────────────────────────────────
        return {
            'is_spam':      analysis['is_spam'],
            'spam_score':   analysis['spam_score'],
            'confidence':   analysis['confidence'],
            'reasons':      reasons,
            'disposition':  disposition,
            'blocked':      disposition == DISPOSITION_BLOCK,
            'sanitised':    sanitised,
            'stage_results': stage_results,
            # Forward useful fields from deep analysis
            'keyword_hits':  analysis.get('keyword_hits', []),
            'url_count':     analysis.get('url_count', 0),
            'layer_scores':  analysis.get('layer_scores', {}),
        }

    # ── Stage Implementations ─────────────────────────────────────────────────

    def _validate_inputs(
        self, subject: str, body: str, sender_email: str
    ) -> Tuple[bool, List[str]]:
        """
        Structural / format validation before any analysis.
        Returns (is_valid, list_of_failure_reasons).
        """
        reasons: List[str] = []

        # Null / missing fields
        if not isinstance(subject, str) or not isinstance(body, str):
            reasons.append("Subject and body must be strings")
        if not subject or not subject.strip():
            reasons.append("Subject is empty")
        if not body or not body.strip():
            reasons.append("Body is empty")

        # Length guards
        if subject and len(subject) > MAX_SUBJECT_LEN:
            reasons.append(f"Subject exceeds {MAX_SUBJECT_LEN} character RFC limit")
        if body and len(body.encode('utf-8')) > MAX_BODY_LEN:
            reasons.append(f"Body exceeds maximum allowed size (10 MB)")

        # Sender email format
        if not sender_email or '@' not in sender_email:
            reasons.append("Sender email is malformed or missing")
        elif not re.match(
            r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$',
            sender_email.strip()
        ):
            reasons.append(f"Sender email fails RFC format check: {sender_email}")

        # CRLF injection in subject (header injection)
        if subject and re.search(r'[\r\n]', subject):
            reasons.append("CRLF injection attempt detected in subject")

        return len(reasons) == 0, reasons

    def _check_rate_limit(
        self, email: str, tier: str = 'normal'
    ) -> Tuple[bool, List[str]]:
        """
        Sliding-window rate limiter with burst detection.

        Two limits checked:
        1. Sustained rate  (e.g. 10 emails / 60 seconds)
        2. Burst rate      (e.g. 4 emails / 5 seconds)
        """
        cfg = RATE_LIMIT_TIERS.get(tier, RATE_LIMIT_TIERS['normal'])
        now = datetime.now().timestamp()

        if email not in self._rate_buckets:
            self._rate_buckets[email] = deque()

        bucket = self._rate_buckets[email]

        # Prune expired entries (beyond the longer window)
        max_window = max(cfg['window_sec'], cfg['burst_window'])
        while bucket and (now - bucket[0]) > max_window:
            bucket.popleft()

        # Burst check
        burst_cutoff = now - cfg['burst_window']
        burst_count  = sum(1 for t in bucket if t > burst_cutoff)
        if burst_count >= cfg['burst_max']:
            return False, [
                f"Burst rate limit exceeded: {burst_count} emails in {cfg['burst_window']}s "
                f"(max {cfg['burst_max']})"
            ]

        # Sustained check
        window_cutoff = now - cfg['window_sec']
        window_count  = sum(1 for t in bucket if t > window_cutoff)
        if window_count >= cfg['max_emails']:
            return False, [
                f"Rate limit exceeded: {window_count} emails in {cfg['window_sec']}s "
                f"(max {cfg['max_emails']})"
            ]

        bucket.append(now)
        return True, []

    def _sanitise(
        self, subject: str, body: str
    ) -> Tuple[str, str, bool, List[str]]:
        """
        Multi-pass content sanitisation.
        Returns (clean_subject, clean_body, was_modified, changes_list).
        """
        changes:    List[str] = []
        orig_subj  = subject
        orig_body  = body

        # ── Null bytes ───────────────────────────────────────────────────────
        if '\x00' in subject:
            subject = subject.replace('\x00', '')
            changes.append("Null bytes removed from subject")
        if '\x00' in body:
            body = body.replace('\x00', '')
            changes.append("Null bytes removed from body")

        # ── CRLF injection in body (not subject — already blocked in validation)
        if re.search(r'(?i)(content-type|bcc|cc|to|from):\s', body):
            body = re.sub(r'(?im)^(content-type|bcc|cc|to|from):\s.*$', '[HEADER REMOVED]', body)
            changes.append("Potential email header injection neutralised in body")

        # ── JavaScript event handlers / data URIs in body ────────────────────
        if re.search(r'(?i)\bon\w+\s*=', body):
            body = re.sub(r'(?i)\bon\w+\s*=\s*["\'][^"\']*["\']', '', body)
            changes.append("JavaScript event handlers removed")

        if re.search(r'(?i)javascript:', body):
            body = re.sub(r'(?i)javascript:', 'BLOCKED:', body)
            changes.append("JavaScript URI scheme neutralised")

        if re.search(r'(?i)vbscript:', body):
            body = re.sub(r'(?i)vbscript:', 'BLOCKED:', body)
            changes.append("VBScript URI scheme neutralised")

        # ── Script / iframe tags ─────────────────────────────────────────────
        if re.search(r'(?is)<\s*(script|iframe|object|embed|applet)\b', body):
            body = re.sub(r'(?is)<\s*(script|iframe|object|embed|applet)\b.*?</\1\s*>', '[REMOVED]', body)
            body = re.sub(r'(?is)<\s*(script|iframe|object|embed|applet)\b[^>]*/?\s*>', '[REMOVED]', body)
            changes.append("Potentially dangerous HTML tags (script/iframe/object) removed")

        # ── SQL / NoSQL injection patterns in body ───────────────────────────
        sqli_pattern = r"(?i)(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|xp_)\b.*\b(from|into|table|where|set)\b)"
        if re.search(sqli_pattern, body):
            body = re.sub(sqli_pattern, '[SQL REMOVED]', body)
            changes.append("SQL injection pattern neutralised in body")

        # ── Unicode RTL override ─────────────────────────────────────────────
        if '\u202e' in body or '\u202d' in body:
            body = body.replace('\u202e', '').replace('\u202d', '')
            changes.append("Right-to-left override characters removed")

        sanitised = (subject != orig_subj) or (body != orig_body)
        return subject, body, sanitised, changes

    def _screen_attachments(
        self, attachments: List[dict]
    ) -> Tuple[bool, List[str]]:
        """
        Validate attachments for blocked types / extensions.

        Each attachment dict should have:
            filename  : str
            mime_type : str
            size_bytes: int  (optional)
        """
        reasons: List[str] = []

        for att in attachments:
            filename  = att.get('filename', '') or ''
            mime_type = (att.get('mime_type') or 'application/octet-stream').lower().split(';')[0].strip()

            # Blocked MIME type
            if mime_type in BLOCKED_MIME_TYPES:
                reasons.append(f"Attachment '{filename}' has blocked MIME type ({mime_type})")
                return False, reasons

            # Blocked extension
            ext = ''
            if '.' in filename:
                ext = '.' + filename.rsplit('.', 1)[-1].lower()
            if ext in BLOCKED_EXTENSIONS:
                reasons.append(f"Attachment '{filename}' has blocked extension ({ext})")
                return False, reasons

            # Double extension (e.g. document.pdf.exe)
            parts = filename.rsplit('.', 2)
            if len(parts) == 3:
                inner_ext = '.' + parts[1].lower()
                if inner_ext in BLOCKED_EXTENSIONS:
                    reasons.append(f"Attachment '{filename}' uses double extension to disguise executable")
                    return False, reasons

            # MIME type / extension mismatch (basic)
            mime_ext_map = {
                'image/jpeg': {'.jpg', '.jpeg'},
                'image/png':  {'.png'},
                'image/gif':  {'.gif'},
                'text/plain': {'.txt'},
                'application/pdf': {'.pdf'},
            }
            if mime_type in mime_ext_map and ext and ext not in mime_ext_map[mime_type]:
                reasons.append(
                    f"Attachment '{filename}': declared MIME type ({mime_type}) "
                    f"does not match extension ({ext}) — possible masquerading"
                )
                # This is a warning, not a block — return still True but flag it

        return True, reasons

    def _decide_disposition(
        self, spam_score: float, is_spam: bool, was_sanitised: bool
    ) -> str:
        """
        Map spam score + context to a disposition level.

        0.0 – 0.24  → pass
        0.25 – 0.49 → warn        (suspicious but not confirmed)
        0.50 – 0.74 → quarantine  (probable spam, stored but flagged)
        0.75 – 1.0  → block       (high-confidence spam / phishing)
        """
        if spam_score >= 0.75:
            return DISPOSITION_BLOCK
        if spam_score >= 0.50 or is_spam:
            return DISPOSITION_QUARANTINE
        if spam_score >= 0.25 or was_sanitised:
            return DISPOSITION_WARN
        return DISPOSITION_PASS

    # ── Audit ─────────────────────────────────────────────────────────────────

    def _audit(
        self,
        sender:    str,
        subject:   str,
        analysis:  dict,
        disposition: str,
        sanitised: bool = False,
    ):
        """Append a structured audit-log entry."""
        entry = {
            'timestamp':      datetime.utcnow().isoformat() + 'Z',
            'sender':         sender,
            'subject_hash':   hashlib.sha256(subject.encode('utf-8', 'replace')).hexdigest()[:24],
            'spam_score':     analysis.get('spam_score', 0.0),
            'is_spam':        analysis.get('is_spam', False),
            'confidence':     analysis.get('confidence', 'Unknown'),
            'disposition':    disposition,
            'sanitised':      sanitised,
            'reason_count':   len(analysis.get('reasons', [])),
            'layer_scores':   analysis.get('layer_scores', {}),
            'violations':     self._violations.get(sender, 0),
        }
        self._audit_log.append(entry)

    def _record_violation(self, sender: str):
        """Increment per-sender violation counter."""
        self._violations[sender] = self._violations.get(sender, 0) + 1

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _block_result(reasons: List[str]) -> dict:
        return {
            'is_spam':      True,
            'spam_score':   1.0,
            'confidence':   'Very High',
            'reasons':      reasons,
            'disposition':  DISPOSITION_BLOCK,
            'blocked':      True,
            'sanitised':    False,
            'stage_results': {},
            'keyword_hits':  [],
            'url_count':     0,
            'layer_scores':  {},
        }

    # ── Admin API ─────────────────────────────────────────────────────────────

    def get_audit_log(self, limit: int = 100) -> List[dict]:
        """Return the most recent `limit` audit entries."""
        entries = list(self._audit_log)
        return entries[-limit:]

    def get_audit_stats(self) -> dict:
        """Aggregate statistics over the in-memory audit log."""
        entries = list(self._audit_log)
        if not entries:
            return {'total': 0}
        total   = len(entries)
        spam    = sum(1 for e in entries if e['is_spam'])
        blocked = sum(1 for e in entries if e['disposition'] == DISPOSITION_BLOCK)
        warned  = sum(1 for e in entries if e['disposition'] == DISPOSITION_WARN)
        avg_score = sum(e['spam_score'] for e in entries) / total
        return {
            'total':       total,
            'spam':        spam,
            'clean':       total - spam,
            'blocked':     blocked,
            'warned':      warned,
            'spam_rate':   round(spam / total, 3),
            'avg_score':   round(avg_score, 3),
            'strict_senders': list(self._strict_senders),
        }

    def add_strict_sender(self, email: str):
        """Permanently tighten rate limits for a sender."""
        self._strict_senders.add(email.lower())

    def remove_strict_sender(self, email: str):
        self._strict_senders.discard(email.lower())

    def reset_violations(self, email: str):
        """Clear violation history for a sender (e.g. after manual review)."""
        self._violations.pop(email, None)
        self._strict_senders.discard(email)