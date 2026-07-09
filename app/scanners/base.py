"""
Définition des classes de base pour les scanners de sécurité (base.py).

Ce module contient la définition de la structure de données ScanResult et la classe
abstraite BaseScanner dont hériteront tous les modules de détection d'entrée et de sortie.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Any

@dataclass
class ScanResult:
    """
    Structure de données standardisée représentant le verdict d'un scanner.
    """
    detector: str           # Nom du scanner de sécurité (ex: PromptInjectionScanner)
    score: float            # Score de risque estimé (entre 0.0 et 1.0)
    confidence: float       # Confiance du scanner dans sa prédiction (entre 0.0 et 1.0)
    severity: str           # Sévérité du risque : LOW / MEDIUM / HIGH / CRITICAL
    is_valid: bool          # Indique si le contenu est sûr (True) ou malveillant/suspect (False)
    evidence: List[Any] = field(default_factory=list)      # Éléments de preuve détectés
    sanitized_text: str = ""                               # Texte après traitement/anonymisation
    message: str = ""                                      # Message décrivant la détection
    owasp_ref: str = ""                                    # Référence OWASP Top 10 LLM (ex: LLM01)
    mitre_ref: str = ""                                    # Référence MITRE ATLAS (ex: AML.T0051)

    def to_dict(self) -> dict:
        """
        Convertit le résultat du scan en dictionnaire JSON-serializable.
        """
        return {
            "detector": self.detector,
            "score": self.score,
            "confidence": self.confidence,
            "severity": self.severity,
            "is_valid": self.is_valid,
            "evidence": self.evidence,
            "sanitized_text": self.sanitized_text,
            "message": self.message,
            "owasp_ref": self.owasp_ref,
            "mitre_ref": self.mitre_ref
        }

class BaseScanner(ABC):
    """
    Classe de base abstraite pour tous les scanners de la Secure AI Gateway.
    Chaque scanner doit hériter de cette classe et implémenter la méthode 'scan'.
    """
    
    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse le texte fourni et retourne un objet ScanResult.
        
        Args:
            text (str): Le texte du prompt (entrée) ou de la réponse LLM (sortie).
            **kwargs: Arguments additionnels spécifiques à certains scanners.
            
        Returns:
            ScanResult: Le résultat détaillé du diagnostic de sécurité.
        """
        pass
