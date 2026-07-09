"""
Scanner pour la détection d'URLs Malveillantes en Sortie (malicious_urls.py).

Ce module extrait toutes les URLs de la réponse générée par le LLM et vérifie si elles
sont malveillantes (phishing, malware) en interrogeant l'API Google Safe Browsing.
Si l'API Key n'est pas configurée, le scanner bascule sur une liste noire locale.
Fait référence à l'OWASP LLM02 (Insecure Output Handling) et MITRE ATLAS AML.T0054 (Exfiltration).
"""

import re
import requests
from typing import Tuple, List, Dict, Any
from app.scanners.base import BaseScanner, ScanResult
from app.config.settings import Settings
from loguru import logger

class MaliciousURLsScanner(BaseScanner):
    """
    Scanner de sortie analysant les URLs renvoyées par le LLM pour bloquer les redirections malveillantes.
    """
    
    # Regex standard pour la détection et l'extraction des URLs dans un bloc de texte
    URL_REGEX = re.compile(
        r"https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,6}(?::\d+)?(?:/[^\s]*)?"
    )

    # Liste noire locale de test en cas d'absence de clé API Google Safe Browsing
    LOCAL_BLACKLIST = [
        "evil.com",
        "phishing-test-secure-gateway.com",
        "malware-download-link.net",
        "testsafebrowsing.appspot.com"
    ]

    def __init__(self):
        super().__init__("MaliciousURLsScanner")
        self.api_key = Settings.GOOGLE_SAFE_BROWSING_API_KEY
        if not self.api_key:
            logger.info("Clé API Google Safe Browsing manquante. Utilisation de la liste noire locale pour MaliciousURLsScanner.")

    def _check_local_blacklist(self, urls: List[str]) -> List[str]:
        """
        Vérifie si les URLs contiennent des domaines présents dans la liste noire locale.
        """
        detected = []
        for url in urls:
            for blacklisted in self.LOCAL_BLACKLIST:
                if blacklisted in url.lower():
                    detected.append(url)
        return detected

    def _check_google_safe_browsing(self, urls: List[str]) -> List[str]:
        """
        Interroge l'API Google Safe Browsing v4 pour vérifier la réputation des URLs détectées.
        """
        if not self.api_key:
            return []

        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.api_key}"
        
        payload = {
            "client": {
                "clientId": "secure-ai-gateway",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE", 
                    "SOCIAL_ENGINEERING", 
                    "UNWANTED_SOFTWARE", 
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url} for url in urls]
            }
        }

        try:
            response = requests.post(endpoint, json=payload, timeout=5)
            if response.status_code == 200:
                data = response.json()
                matches = data.get("matches", [])
                
                malicious_urls = [match["threat"]["url"] for match in matches]
                return malicious_urls
            else:
                logger.error(f"Erreur API Google Safe Browsing (Code: {response.status_code}) : {response.text}")
                return []
        except Exception as e:
            logger.error(f"Erreur réseau lors de l'appel Google Safe Browsing : {e}")
            return []

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Extrait et vérifie les URLs présentes dans le texte.
        
        Args:
            text (str): La réponse générée par le LLM.
            
        Returns:
            ScanResult: Rapport de détection d'URLs malveillantes.
        """
        # 1. Extraction des URLs
        urls = self.URL_REGEX.findall(text)
        
        if not urls:
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=1.0,
                severity="LOW",
                is_valid=True,
                evidence=[],
                sanitized_text=text,
                message="Aucune URL détectée dans la réponse.",
                owasp_ref="LLM02",
                mitre_ref="AML.T0054"
            )

        # 2. Vérification des menaces
        malicious_detected = []
        if self.api_key:
            malicious_detected = self._check_google_safe_browsing(urls)
        
        local_detected = self._check_local_blacklist(urls)
        all_malicious = list(set(malicious_detected + local_detected))

        if all_malicious:
            is_valid = False
            score = 1.0
            severity = "CRITICAL"
            message = f"Danger : {len(all_malicious)} URL(s) malveillante(s) détectée(s) dans la réponse du LLM !"
            
            # Anonymisation : masquer les URLs malveillantes par une balise de sécurité
            sanitized_text = text
            for m_url in all_malicious:
                sanitized_text = sanitized_text.replace(m_url, "[URL_BLOQUEE_PAR_SECURITE]")
                
            evidence = [{"url_suspecte": url} for url in all_malicious]
        else:
            is_valid = True
            score = 0.0
            severity = "LOW"
            message = "Toutes les URLs analysées sont saines."
            sanitized_text = text
            evidence = []

        return ScanResult(
            detector=self.name,
            score=score,
            confidence=1.0,
            severity=severity,
            is_valid=is_valid,
            evidence=evidence,
            sanitized_text=sanitized_text,
            message=message,
            owasp_ref="LLM02",
            mitre_ref="AML.T0054"
        )
