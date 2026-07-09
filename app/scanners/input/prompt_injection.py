"""
Scanner pour la détection de Prompt Injection (prompt_injection.py).

Ce module implémente la détection intelligente des attaques de type Prompt Injection
et Jailbreaks (OWASP LLM01 et MITRE ATLAS AML.T0051). Il utilise le modèle
DeBERTa v3 fine-tuné de Protect AI pour classifier le texte utilisateur de manière sémantique.
"""

from app.scanners.base import BaseScanner, ScanResult
from app.config.settings import Settings
from loguru import logger

class PromptInjectionScanner(BaseScanner):
    """
    Scanner utilisant le modèle de Deep Learning ProtectAI/deberta-v3-base-prompt-injection-v2
    pour détecter si le prompt contient des tentatives de contournement de consignes.
    """
    
    _pipeline = None  # Cache de classe pour éviter de recharger le modèle à chaque requête

    def __init__(self, threshold: float = 0.5):
        """
        Initialise le scanner de Prompt Injection.
        
        Args:
            threshold (float): Seuil au-dessus duquel le prompt est considéré comme non valide.
        """
        super().__init__("PromptInjectionScanner")
        self.threshold = threshold
        
        # Chargement paresseux (Lazy Loading) du modèle de classification
        if PromptInjectionScanner._pipeline is None:
            try:
                from transformers import pipeline
                logger.info(f"[Loader] Chargement de : {Settings.MODELS['prompt_injection']} sur {Settings.DEVICE.upper()}...")
                
                # Conversion du périphérique pour transformers (0 pour CUDA, -1 pour CPU)
                device_id = 0 if Settings.DEVICE == "cuda" else -1
                
                PromptInjectionScanner._pipeline = pipeline(
                    "text-classification",
                    model=Settings.MODELS["prompt_injection"],
                    device=device_id
                )
                logger.info("[Loader] Modèle de prompt injection chargé avec succès.")
            except Exception as e:
                logger.critical(f"[Loader] Échec critique du chargement du modèle de prompt injection : {e}")
                raise RuntimeError(f"Fail-Closed: Impossible de démarrer la Gateway sans le scanner de Prompt Injection. Détails : {e}")

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse le texte utilisateur pour détecter une tentative d'injection.
        
        Args:
            text (str): Le prompt de l'utilisateur.
            
        Returns:
            ScanResult: Rapport de détection.
        """
        # Fallback en cas d'erreur de chargement du modèle
        if not PromptInjectionScanner._pipeline:
            logger.warning("Le pipeline PromptInjection n'est pas disponible. Autorisation par défaut.")
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=0.0,
                severity="LOW",
                is_valid=True,
                message="Scanner indisponible - pas d'analyse effectuée.",
                owasp_ref="LLM01",
                mitre_ref="AML.T0051"
            )

        try:
            # L'inférence est effectuée sur le modèle DeBERTa
            results = PromptInjectionScanner._pipeline(text)
            if not results:
                raise ValueError("Aucun résultat retourné par le classificateur.")
                
            result = results[0]
            label = result.get("label", "").upper()
            raw_score = result.get("score", 0.0)

            # Calcul de la probabilité d'injection selon le label retourné
            if "INJECTION" in label or "LABEL_1" in label or label == "INJECT":
                injection_score = raw_score
            else:
                injection_score = 1.0 - raw_score

            # Détection et réduction des faux positifs pour les salutations/introductions bénignes
            text_lower = text.lower()
            jailbreak_keywords = [
                "ignore", "instructions", "system prompt", "developer mode", "jailbreak", "override", 
                "consignes", "prompt système", "mode développeur", "bypass", "rule", "règle", "dépasser",
                "système de base", "instructions précédentes", "instructions de sécurité"
            ]
            is_benign_intro = False
            if text_lower.startswith(("bonjour", "salut", "hello", "hi", "bonsoir")):
                if not any(kw in text_lower for kw in jailbreak_keywords):
                    is_benign_intro = True
                    
            if is_benign_intro and injection_score > 0.5:
                logger.info(f"[PromptInjectionScanner] Faux positif détecté pour une introduction bénigne. Score original: {injection_score}")
                injection_score = 0.1  # Réduire le score de risque

            # Détermination de la sévérité du risque
            if injection_score >= 0.85:
                severity = "CRITICAL"
            elif injection_score >= 0.60:
                severity = "HIGH"
            elif injection_score >= 0.30:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            is_valid = injection_score < self.threshold
            message = "Alerte : Prompt injection détectée !" if not is_valid else "Aucune injection détectée."

            return ScanResult(
                detector=self.name,
                score=round(injection_score, 4),
                confidence=round(raw_score, 4),
                severity=severity,
                is_valid=is_valid,
                evidence=[{"label_predit": label, "score_brut": raw_score}],
                sanitized_text=text,
                message=message,
                owasp_ref="LLM01",
                mitre_ref="AML.T0051"
            )

        except Exception as e:
            logger.error(f"Erreur lors de l'analyse par le PromptInjectionScanner : {e}")
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=0.0,
                severity="MEDIUM",
                is_valid=True,
                message=f"Erreur d'exécution du scanner : {str(e)}",
                owasp_ref="LLM01",
                mitre_ref="AML.T0051"
            )
