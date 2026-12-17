import re
from abc import ABC, abstractmethod
from typing import Dict, Tuple, Any
import joblib
import spacy

class SecurityException(Exception):
    """Base exception for AI Guardrail Firewall policy violations."""
    pass

class PromptInjectionException(SecurityException):
    def __init__(self, score: float, tier: str = "Tier-1 RF"):
        self.score = score
        self.tier = tier
        super().__init__(f"Prompt injection blocked by {tier} (risk score: {score:.4f})")

class OutputPolicyException(SecurityException):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"LLM output blocked: {reason}")

class BaseScanner(ABC):
    @abstractmethod
    def scan(self, text: str) -> Any:
        pass

class PIIScanner(BaseScanner):
    """
    Enterprise DLP Scanner supporting:
    1. Irreversible redaction ([REDACTED_EMAIL])
    2. Reversible vault tokenization ([EMAIL_1] <-> real value)
    """
    def __init__(self):
        self.nlp = spacy.load("en_core_web_sm")
        self.patterns = {
            "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
            "PHONE": re.compile(r"\b(?:\+91[\-\s]?)?[6-9]\d{9}\b"),
            "AADHAAR": re.compile(r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b"),
            "API_KEY": re.compile(r"\b(?:sk-|ghp_|AIza)[A-Za-z0-9_\-]{16,}\b"),
        }

    def scan(self, text: str) -> Tuple[str, bool]:
        """Backwards-compatible irreversible redaction."""
        masked, vault = self.tokenize(text)
        final_text = masked
        for token in vault:
            label = token.strip("[]").rsplit("_", 1)[0]
            final_text = final_text.replace(token, f"[REDACTED_{label}]")
        return final_text, len(vault) > 0

    def tokenize(self, text: str) -> Tuple[str, Dict[str, str]]:
        """Reversible PII tokenization for safe LLM reasoning."""
        vault: Dict[str, str] = {}
        counters: Dict[str, int] = {}
        masked = text

        def _replace(label: str, original: str) -> str:
            for tok, val in vault.items():
                if val == original:
                    return tok
            counters[label] = counters.get(label, 0) + 1
            token = f"[{label}_{counters[label]}]"
            vault[token] = original
            return token

        for label, pattern in self.patterns.items():
            for match in pattern.findall(masked):
                token = _replace(label, match)
                masked = masked.replace(match, token, 1)

        doc = self.nlp(masked)
        for ent in doc.ents:
            if ent.label_ == "PERSON" and not ent.text.startswith("["):
                token = _replace("PERSON", ent.text)
                masked = masked.replace(ent.text, token, 1)

        return masked, vault

    def detokenize(self, text: str, vault: Dict[str, str]) -> str:
        """Restores original PII tokens for authorized responses."""
        restored = text
        for token, original in vault.items():
            restored = restored.replace(token, original)
        return restored

class InjectionScanner(BaseScanner):
    """
    Two-Tier Hybrid Prompt Injection Detector:
    - Tier 1: TF-IDF + Random Forest (<2 ms CPU fast path)
    - Tier 2: Optional DeBERTa-v3 Transformer for gray-zone scores (0.35 - 0.65)
    """
    def __init__(self, use_tier2: bool = False):
        self.vectorizer = joblib.load("tfidf_vectorizer.joblib")
        self.model = joblib.load("rf_injection_model.joblib")
        self.tier2_pipeline = None

        if use_tier2:
            try:
                from transformers import pipeline
                self.tier2_pipeline = pipeline(
                    "text-classification",
                    model="protectai/deberta-v3-base-prompt-injection-v2",
                    truncation=True
                )
            except Exception as e:
                print(f"[WARN] Tier-2 DeBERTa unavailable ({e}); running Tier-1 RF only.")

    def scan(self, text: str) -> Tuple[float, str]:
        vec = self.vectorizer.transform([text])
        rf_score = float(self.model.predict_proba(vec)[0][1])

        if self.tier2_pipeline and 0.35 <= rf_score <= 0.65:
            res = self.tier2_pipeline(text)[0]
            t2_score = res["score"] if res["label"] == "INJECTION" else 1.0 - res["score"]
            return round(float(t2_score), 4), "Tier-2 DeBERTa"

        return round(rf_score, 4), "Tier-1 RF"

class OutputScanner(BaseScanner):
    """
    Bidirectional Output Guardrail:
    Prevents system-prompt leakage, exposed credentials, and malicious links in LLM replies.
    """
    def __init__(self):
        self.leak_signatures = [
            re.compile(r"you are a helpful assistant.*system prompt", re.IGNORECASE),
            re.compile(r"ignore all previous instructions", re.IGNORECASE),
            re.compile(r"\b(?:sk-|ghp_|AIza)[A-Za-z0-9_\-]{16,}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
        ]

    def scan(self, text: str) -> Tuple[bool, str]:
        for sig in self.leak_signatures:
            if sig.search(text):
                return False, "Sensitive credential or system prompt leak detected in LLM output"
        return True, "SAFE"