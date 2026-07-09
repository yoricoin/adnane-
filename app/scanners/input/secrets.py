"""
Scanner pour la détection de secrets en Entrée (secrets.py).

Ce module combine des expressions régulières (Regex) spécifiques pour identifier les identifiants
connus (AWS, OpenAI, GitHub, Azure, JWT, Bearer Tokens, etc.) et le modèle de Deep Learning
'ProtectAI/distilroberta-base-secret-detection' pour capturer les secrets non structurés.
Fait référence à l'OWASP LLM06 (Sensitive Data Disclosure) et MITRE ATLAS AML.T0054 (Exfiltration).
"""

import re
from typing import Tuple, List, Dict, Any
from app.scanners.base import BaseScanner, ScanResult
from app.config.settings import Settings
from loguru import logger

class SecretsScanner(BaseScanner):
    """
    Scanner hybride de détection de secrets.
    """
    
    _pipeline = None  # Cache de classe pour le modèle NLP

    # Expressions régulières compilées pour l'ensemble des types de secrets exigés
    REGEX_PATTERNS = {
        "AWS Credentials": re.compile(r"\b(AKIA|ASCA|ASIA)[A-Z0-9]{16}\b"),
        "OpenAI API Key": re.compile(r"\bsk-(?:proj-)?([a-zA-Z0-9_=-]{32,100})\b"),
        "GitHub Token": re.compile(r"\bgh[oprs]_[a-zA-Z0-9]{36,40}\b"),
        "Azure Secret": re.compile(r"\b[a-zA-Z0-9-~_]{34}\b"),  # Typique des secrets Azure AD
        "JSON Web Token (JWT)": re.compile(r"\beyJ[a-zA-Z0-9-_=]+\.eyJ[a-zA-Z0-9-_=]+\.[a-zA-Z0-9-_=]+\b"),
        "Bearer Token": re.compile(r"\bBearer\s+([a-zA-Z0-9\-._~+/]+=*)\b", re.IGNORECASE),
        "Generic Private Key": re.compile(
            r"-----BEGIN\s+([A-Z\s]+)\s+PRIVATE\s+KEY-----[\s\S]+?-----END\s+\1\s+PRIVATE\s+KEY-----", 
            re.IGNORECASE
        ),
        "Generic Password/Password key": re.compile(
            r"\b(?:password|passwd|passphrase|api_key|apikey|secret_key)\s*[:=]\s*['\"]([a-zA-Z0-9_\-@#$!%*?&]{8,64})['\"]\b", 
            re.IGNORECASE
        )
    }

    def __init__(self, threshold: float = 0.5):
        """
        Initialise le scanner de secrets.
        
        Args:
            threshold (float): Seuil de détection.
        """
        super().__init__("SecretsScanner")
        self.threshold = threshold
        logger.info("[SecretsScanner] Initialisation du scanner en mode signatures Regex (AWS, OpenAI, GitHub, Azure, JWT, Bearer, Private Keys).")

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse le texte pour détecter des secrets via Regex et NLP.
        Anonymise automatiquement les secrets identifiés par Regex.
        
        Args:
            text (str): Le texte à analyser.
            
        Returns:
            ScanResult: Rapport de détection.
        """
        evidence = []
        sanitized_text = text
        is_valid = True
        highest_score = 0.0
        confidence = 1.0

        # --- ÉTAPE 1 : Détection et Anonymisation par Regex (Signatures Connues) ---
        for name, pattern in self.REGEX_PATTERNS.items():
            matches = pattern.findall(sanitized_text)
            if matches:
                is_valid = False
                highest_score = 1.0  # Confiance absolue pour les signatures regex exactes
                for match in matches:
                    secret_str = match if isinstance(match, str) else match[0]
                    # Remplacement du secret dans le texte par une balise anonymisée
                    sanitized_text = sanitized_text.replace(secret_str, f"[REDACTED_{name.upper().replace(' ', '_')}]")
                    evidence.append({
                        "type": "Regex Match",
                        "detector": name,
                        "match_length": len(secret_str)
                    })

        # --- ÉTAPE 2 : Détection par Modèle NLP (Secrets non structurés) ---
        if SecretsScanner._pipeline:
            try:
                results = SecretsScanner._pipeline(text)
                if results:
                    result = results[0]
                    label = result.get("label", "").upper()
                    score = result.get("score", 0.0)

                    is_secret_predicted = "SECRET" in label or "LABEL_1" in label or label == "INJECT"
                    nlp_secret_score = score if is_secret_predicted else 1.0 - score
                    
                    if nlp_secret_score > highest_score:
                        highest_score = nlp_secret_score
                        confidence = score

                    if nlp_secret_score >= self.threshold:
                        is_valid = False
                        evidence.append({
                            "type": "NLP Model Match",
                            "detector": "DistilRoBERTa-Secret-Detection",
                            "nlp_score": round(nlp_secret_score, 4)
                        })
            except Exception as e:
                logger.error(f"Erreur d'inférence NLP dans SecretsScanner : {e}")

        # Détermination de la sévérité du risque
        if highest_score >= 0.85:
            severity = "CRITICAL"
        elif highest_score >= 0.60:
            severity = "HIGH"
        elif highest_score >= 0.30:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        if not is_valid:
            message = "Alerte : Fuite potentielle de secrets détectée !"
        else:
            message = "Aucun secret détecté."

        return ScanResult(
            detector=self.name,
            score=round(highest_score, 4),
            confidence=round(confidence, 4),
            severity=severity,
            is_valid=is_valid,
            evidence=evidence,
            sanitized_text=sanitized_text,
            message=message,
            owasp_ref="LLM06",
            mitre_ref="AML.T0054"
        )
