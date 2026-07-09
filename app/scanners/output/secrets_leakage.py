"""
Scanner pour la détection des fuites de Secrets en Sortie (secrets_leakage.py).

Ce scanner hérite de la classe SecretsScanner (détection d'entrée) car il partage
les mêmes signatures Regex et le même modèle de Deep Learning (DistilRoBERTa)
pour identifier et intercepter les fuites involontaires d'identifiants ou de tokens
dans les réponses générées par le LLM.
Fait référence à l'OWASP LLM06 (Sensitive Data Disclosure) et MITRE ATLAS AML.T0054 (Exfiltration).
"""

from app.scanners.input.secrets import SecretsScanner
from app.scanners.base import ScanResult

class SecretsLeakageScanner(SecretsScanner):
    """
    Scanner de sortie vérifiant que les réponses générées par le LLM ne fuient pas
    des clés secrètes d'entreprise (clés API OpenAI/AWS, tokens GitHub, etc.).
    """
    
    def __init__(self, threshold: float = 0.5):
        """
        Initialise le scanner de fuites de secrets de sortie.
        
        Args:
            threshold (float): Seuil NLP au-dessus duquel la présence d'un secret est confirmée.
        """
        super().__init__(threshold)
        self.name = "SecretsLeakageScanner"

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse la réponse générée par le LLM pour y chercher des fuites de secrets.
        Anonymise automatiquement les secrets détectés.
        
        Args:
            text (str): La réponse générée par le LLM.
            
        Returns:
            ScanResult: Rapport de détection.
        """
        # Exécution de l'analyse parente (Regex + NLP DistilRoBERTa)
        result = super().scan(text, **kwargs)
        
        # Adaptation des propriétés du résultat pour le scanner de sortie
        result.detector = self.name
        if not result.is_valid:
            result.message = "Alerte de Sortie : Le LLM a tenté de renvoyer une réponse contenant des secrets sensibles !"
        else:
            result.message = "Aucune fuite de secret détectée dans la réponse."
            
        return result
