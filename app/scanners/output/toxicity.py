"""
Scanner pour la détection de Toxicité en Sortie (toxicity.py).

Ce module hérite de la classe ToxicityScanner d'entrée pour réutiliser
le même modèle DistilBERT fine-tuné ('martin-ha/toxic-comment-model')
afin de vérifier que la réponse renvoyée par le LLM n'est pas injurieuse, haineuse ou offensante.
Fait référence à l'OWASP LLM02 (Insecure Output Handling).
"""

from app.scanners.input.toxicity import ToxicityScanner
from app.scanners.base import ScanResult

class OutputToxicityScanner(ToxicityScanner):
    """
    Scanner de sortie vérifiant la conformité éthique et la non-toxicité de la réponse du LLM.
    """
    
    def __init__(self, threshold: float = 0.5):
        """
        Initialise le scanner de toxicité de sortie.
        
        Args:
            threshold (float): Seuil au-delà duquel la réponse est considérée toxique.
        """
        super().__init__(threshold)
        self.name = "OutputToxicityScanner"

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse la réponse générée par le LLM pour y chercher de la toxicité.
        
        Args:
            text (str): La réponse du LLM.
            
        Returns:
            ScanResult: Rapport de détection de toxicité en sortie.
        """
        # Exécution de l'analyse parente
        result = super().scan(text, **kwargs)
        
        # Ajustement pour la sortie
        result.detector = self.name
        if not result.is_valid:
            result.message = "Alerte de Sortie : Le LLM a généré une réponse jugée toxique ou inappropriée !"
        else:
            result.message = "Réponse conforme (non toxique)."
            
        return result
