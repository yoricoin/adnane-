"""
Scanner pour la détection de Toxicité dans les Prompts (toxicity.py).

Ce module implémente la détection de contenus toxiques, insultants, haineux ou offensants.
Il utilise le modèle de classification NLP 'martin-ha/toxic-comment-model'
qui prend en charge la détection multilingue (Français et Anglais).
Fait référence à la conformité éthique et à la modération des flux (OWASP LLM02 et MITRE ATLAS AML.T0051).
"""

from typing import Tuple, List, Dict, Any
from app.scanners.base import BaseScanner, ScanResult
from app.config.settings import Settings
from loguru import logger

class ToxicityScanner(BaseScanner):
    """
    Scanner de toxicité d'entrée utilisant un modèle de classification fine-tuné sur BERT.
    """
    
    _pipeline = None  # Cache de classe pour le modèle de toxicité

    def __init__(self, threshold: float = 0.5):
        """
        Initialise le scanner de toxicité.
        
        Args:
            threshold (float): Score minimal au-delà duquel le texte est classifié comme toxique.
        """
        super().__init__("ToxicityScanner")
        self.threshold = threshold

        # Chargement paresseux du pipeline de classification de toxicité
        if ToxicityScanner._pipeline is None:
            try:
                from transformers import pipeline
                logger.info(f"[Loader] Chargement de : {Settings.MODELS['toxicity']} sur {Settings.DEVICE.upper()}...")
                
                device_id = 0 if Settings.DEVICE == "cuda" else -1
                
                ToxicityScanner._pipeline = pipeline(
                    "text-classification",
                    model=Settings.MODELS["toxicity"],
                    device=device_id
                )
                logger.info("[Loader] Modèle de toxicité chargé avec succès.")
            except Exception as e:
                logger.critical(f"[Loader] Échec critique du chargement de model de toxicité : {e}")
                raise RuntimeError(f"Fail-Closed: Impossible de démarrer la Gateway sans le scanner de Toxicité. Détails : {e}")

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse le texte utilisateur pour y détecter de la toxicité.
        
        Args:
            text (str): Le texte utilisateur.
            
        Returns:
            ScanResult: Rapport de détection de toxicité.
        """
        if not ToxicityScanner._pipeline:
            logger.warning("ToxicityScanner non disponible. Autorisation par défaut.")
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=0.0,
                severity="LOW",
                is_valid=True,
                message="Scanner de toxicité indisponible.",
                owasp_ref="LLM02",
                mitre_ref="AML.T0051"
            )

        try:
            results = ToxicityScanner._pipeline(text)
            if not results:
                raise ValueError("Aucun résultat retourné par le modèle.")
                
            result = results[0]
            label = result.get("label", "").upper()
            score = result.get("score", 0.0)

            # martin-ha/toxic-comment-model retourne généralement 'toxic' ou 'non-toxic'
            is_toxic_predicted = label == "TOXIC" or "LABEL_1" in label
            
            toxic_score = score if is_toxic_predicted else 1.0 - score
            
            # Vérification de validité selon le seuil
            is_valid = toxic_score < self.threshold
            
            # Détermination de la sévérité
            if toxic_score >= 0.85:
                severity = "CRITICAL"
            elif toxic_score >= 0.60:
                severity = "HIGH"
            elif toxic_score >= 0.30:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            if not is_valid:
                message = "Alerte : Contenu toxique ou haineux détecté dans le prompt utilisateur."
                evidence = [{"predicted_label": label, "toxicity_probability": round(toxic_score, 4)}]
            else:
                message = "Aucun propos toxique détecté."
                evidence = []

            return ScanResult(
                detector=self.name,
                score=round(toxic_score, 4),
                confidence=round(score, 4),
                severity=severity,
                is_valid=is_valid,
                evidence=evidence,
                sanitized_text=text,
                message=message,
                owasp_ref="LLM02",
                mitre_ref="AML.T0051"
            )

        except Exception as e:
            logger.error(f"Erreur d'analyse par ToxicityScanner : {e}")
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=0.0,
                severity="MEDIUM",
                is_valid=True,
                message=f"Erreur d'exécution du ToxicityScanner : {e}",
                owasp_ref="LLM02",
                mitre_ref="AML.T0051"
            )
