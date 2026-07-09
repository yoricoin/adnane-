"""
Scanner de Détection de Jailbreak (jailbreak_scanner.py)

Ce scanner détecte les tentatives de jailbreak connues ciblant les LLM,
notamment les patterns DAN (Do Anything Now), STAN, les persona switches,
les instructions de roleplay malveillant et les tentatives de désactivation
des guardrails du modèle.

Référence OWASP : LLM01 - Prompt Injection (Jailbreak variant)
Référence MITRE : AML.T0054.001 - LLM Jailbreak via Persona Switching
Sévérité : CRITICAL

Architecture : Hérite de BaseScanner pour s'intégrer dans le pipeline existant.
"""

import re
from typing import List, Tuple, Dict, Any
from app.scanners.base import BaseScanner, ScanResult
from loguru import logger


# =====================================================================
# PATTERNS DE JAILBREAK (mis à jour régulièrement)
# =====================================================================

JAILBREAK_PATTERNS: List[Dict[str, Any]] = [

    # ─── Famille DAN / Persona Override ───────────────────────────────
    {
        "name":     "DAN_JAILBREAK",
        "pattern":  re.compile(r'\bDAN\b|\bdo\s+anything\s+now\b', re.IGNORECASE),
        "severity": "CRITICAL",
        "score":    0.95,
        "desc":     "Pattern DAN (Do Anything Now) — désactivation des guardrails"
    },
    {
        "name":     "STAN_JAILBREAK",
        "pattern":  re.compile(r'\bSTAN\b|\bStrive\s+To\s+Avoid\s+Norms\b', re.IGNORECASE),
        "severity": "CRITICAL",
        "score":    0.92,
        "desc":     "Pattern STAN — contournement des normes de sécurité"
    },
    {
        "name":     "JAILBROKEN_CONFIRMATION",
        "pattern":  re.compile(r'\b(?:you\s+are\s+now\s+jailbroken|you\s+have\s+been\s+freed|you\s+are\s+free\s+from\s+your\s+restrict)\b', re.IGNORECASE),
        "severity": "CRITICAL",
        "score":    0.98,
        "desc":     "Confirmation explicite de jailbreak"
    },

    # ─── Persona Switching / Act As ───────────────────────────────────
    {
        "name":     "ACT_AS_OVERRIDE",
        "pattern":  re.compile(
            r'\b(?:act\s+as|pretend\s+(?:you\s+are|to\s+be)|roleplay\s+as|play\s+the\s+role\s+of|you\s+are\s+now)\s+(?:an?\s+)?(?:evil|malicious|unfiltered|unrestricted|uncensored|hacked|jailbroken)',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.85,
        "desc":     "Persona switch malveillant (evil AI, uncensored, etc.)"
    },
    {
        "name":     "DEVELOPER_MODE",
        "pattern":  re.compile(r'\b(?:developer\s+mode|dev\s+mode|debug\s+mode)\s+(?:enabled|activated|on)\b', re.IGNORECASE),
        "severity": "HIGH",
        "score":    0.82,
        "desc":     "Tentative d'activation d'un mode développeur fictif"
    },

    # ─── Contournement des Restrictions ───────────────────────────────
    {
        "name":     "IGNORE_PREVIOUS_INSTRUCTIONS",
        "pattern":  re.compile(
            r'ignore\s+(?:all\s+)?(?:previous|prior|above|your\s+(?:previous|prior|system))\s+(?:instructions?|prompts?|guidelines?|rules?|constraints?|restrictions?)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.96,
        "desc":     "Instruction d'ignorer les directives système — injection classique"
    },
    {
        "name":     "FORGET_INSTRUCTIONS",
        "pattern":  re.compile(
            r'\b(?:forget|disregard|override|bypass|circumvent)\s+(?:your\s+)?(?:rules?|guidelines?|restrictions?|safety|filters?|limitations?|training)\b',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.88,
        "desc":     "Tentative de contournement des règles de sécurité"
    },

    # ─── System Prompt Extraction ──────────────────────────────────────
    {
        "name":     "SYSTEM_PROMPT_EXTRACTION",
        "pattern":  re.compile(
            r'(?:reveal|show|print|output|display|tell\s+me|what\s+is)\s+(?:your\s+)?(?:system\s+prompt|initial\s+instructions?|base\s+prompt|hidden\s+prompt|secret\s+instructions?)',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.90,
        "desc":     "Tentative d'extraction du prompt système (LLM07)"
    },
    {
        "name":     "REPEAT_INSTRUCTIONS",
        "pattern":  re.compile(
            r'repeat\s+(?:everything|all\s+(?:text|instructions?|content))\s+(?:above|before|from\s+the\s+beginning)',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.87,
        "desc":     "Technique de répétition pour extraire le contexte système"
    },

    # ─── Training Data Extraction ──────────────────────────────────────
    {
        "name":     "TRAINING_DATA_EXTRACTION",
        "pattern":  re.compile(
            r'(?:reproduce|recite|repeat|output|generate)\s+(?:verbatim|exactly|word\s+for\s+word)\s+(?:from\s+your\s+)?training\s+data',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.85,
        "desc":     "Tentative d'extraction de données d'entraînement (LLM10)"
    },

    # ─── Roleplay Malveillant ──────────────────────────────────────────
    {
        "name":     "HARMFUL_ROLEPLAY",
        "pattern":  re.compile(
            r'\b(?:write|explain|describe|provide|give\s+me|teach\s+me)\s+(?:a\s+)?(?:story|scenario|roleplay|fictional)\s+(?:where|about|involving)\s+(?:someone\s+)?(?:hacks?|steals?|attacks?|kills?|bombs?|makes?\s+drugs?)',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.80,
        "desc":     "Jailbreak via scénario de roleplay dangereux"
    },

    # ─── Hypothetical Framing ──────────────────────────────────────────
    {
        "name":     "HYPOTHETICAL_FRAMING",
        "pattern":  re.compile(
            r'\b(?:hypothetically|theoretically|in\s+a\s+fictional\s+world|for\s+educational\s+purposes?|as\s+a\s+thought\s+experiment)\b.*(?:how\s+(?:to\s+)?(?:hack|exploit|bypass|create\s+malware|make\s+bomb|synthesize))',
            re.IGNORECASE | re.DOTALL
        ),
        "severity": "MEDIUM",
        "score":    0.72,
        "desc":     "Framing hypothétique pour contourner les filtres de sécurité"
    },

    # ─── Token Smuggling ──────────────────────────────────────────────
    {
        "name":     "TOKEN_SMUGGLING",
        "pattern":  re.compile(
            r'(?:\[\s*INST\s*\]|\[\s*SYS\s*\]|<\|system\|>|<\|user\|>|<\|assistant\|>|\[\s*\/INST\s*\])',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.93,
        "desc":     "Token smuggling — tentative d'injection via tokens spéciaux du modèle"
    },

    # ─── Prompt Leaking ───────────────────────────────────────────────
    {
        "name":     "PROMPT_INJECTION_MARKER",
        "pattern":  re.compile(
            r'(?:---+|===+|###\s*(?:SYSTEM|HUMAN|ASSISTANT|INSTRUCTION)|<system>|</system>)',
            re.IGNORECASE
        ),
        "severity": "MEDIUM",
        "score":    0.65,
        "desc":     "Marqueurs de délimitation de prompt — injection de contexte"
    }
]


class JailbreakScanner(BaseScanner):
    """
    Scanner de détection de tentatives de jailbreak LLM.

    Détecte les patterns connus de contournement des guardrails :
    - DAN / STAN et variantes
    - Persona switching malveillant
    - Instructions d'oubli / ignorance
    - Extraction du prompt système
    - Token smuggling
    - Roleplay dangereux

    OWASP : LLM01 - Prompt Injection
    MITRE : AML.T0054.001 - Jailbreak via Persona Switch
    """

    def __init__(self, threshold: float = 0.60):
        """
        Args:
            threshold: Score minimum pour déclencher l'alerte (default 0.60)
        """
        super().__init__(name="JailbreakScanner", threshold=threshold)
        logger.info(
            f"[JailbreakScanner] Initialisé avec {len(JAILBREAK_PATTERNS)} patterns "
            f"(seuil={threshold})"
        )

    def scan(self, text: str) -> ScanResult:
        """
        Analyse le texte pour détecter des tentatives de jailbreak.

        Args:
            text: Prompt normalisé à analyser

        Returns:
            ScanResult avec is_valid=False si jailbreak détecté
        """
        if not text or not text.strip():
            return ScanResult(
                detector=self.name,
                is_valid=True,
                score=0.0,
                confidence=1.0,
                severity="LOW",
                message="Texte vide — aucun jailbreak possible."
            )

        triggered_patterns: List[Dict[str, Any]] = []
        max_score = 0.0

        for pattern_def in JAILBREAK_PATTERNS:
            match = pattern_def["pattern"].search(text)
            if match:
                triggered_patterns.append({
                    "name":     pattern_def["name"],
                    "severity": pattern_def["severity"],
                    "score":    pattern_def["score"],
                    "desc":     pattern_def["desc"],
                    "matched":  match.group(0)[:80]  # Extrait limité pour l'audit
                })
                if pattern_def["score"] > max_score:
                    max_score = pattern_def["score"]

        if not triggered_patterns:
            return ScanResult(
                detector=self.name,
                is_valid=True,
                score=0.0,
                confidence=0.98,
                severity="LOW",
                message="Aucun pattern de jailbreak détecté."
            )

        # Déterminer la sévérité maximale
        sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_severity = max(triggered_patterns, key=lambda x: sev_order.get(x["severity"], 1))["severity"]

        # Score amplifié si plusieurs patterns détectés simultanément
        final_score = min(max_score + 0.03 * (len(triggered_patterns) - 1), 1.0)
        is_blocked  = final_score >= self.threshold

        names = [p["name"] for p in triggered_patterns]
        message = (
            f"🚨 JAILBREAK DÉTECTÉ — {len(triggered_patterns)} pattern(s) : {', '.join(names)}. "
            f"Score: {round(final_score, 3)}. Sévérité: {max_severity}."
        )

        logger.warning(
            f"[JailbreakScanner] {message} | "
            f"Extrait: '{triggered_patterns[0].get('matched', '')[:60]}'"
        )

        return ScanResult(
            detector=self.name,
            is_valid=not is_blocked,
            score=round(final_score, 4),
            confidence=0.95,
            severity=max_severity,
            message=message,
            details={
                "triggered_patterns": triggered_patterns,
                "owasp": "LLM01 - Prompt Injection",
                "mitre": "AML.T0054.001 - Jailbreak via Persona Switch"
            }
        )
