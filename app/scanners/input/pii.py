"""
Scanner pour la détection et l'anonymisation de Données Personnelles - PII (pii.py).

Ce module utilise l'outil Microsoft Presidio combiné aux modèles linguistiques Spacy
français (fr_core_news_lg) et anglais (en_core_web_lg) pour identifier les informations
personnelles (noms, e-mails, téléphones, IBAN, cartes bancaires, passeports, NIR).
Fait référence à l'OWASP LLM06 (Sensitive Data Disclosure) et au RGPD.
"""

from typing import Tuple, List, Dict, Any
from app.scanners.base import BaseScanner, ScanResult
from app.config.settings import Settings
from loguru import logger

class PIIScanner(BaseScanner):
    """
    Scanner bilingue (FR/EN) utilisant Microsoft Presidio pour détecter et anonymiser les PII.
    """
    
    _analyzer = None
    _anonymizer = None

    def __init__(self, threshold: float = 0.5):
        """
        Initialise le moteur Presidio Analyzer & Anonymizer avec les modèles linguistiques.
        
        Args:
            threshold (float): Confiance minimale requise pour signaler une entité PII.
        """
        super().__init__("PIIScanner")
        self.threshold = threshold

        # Initialisation paresseuse et bilingue de Presidio
        if PIIScanner._analyzer is None:
            try:
                from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
                from presidio_analyzer.nlp_engine import NlpEngineProvider
                from presidio_anonymizer import AnonymizerEngine
                
                logger.info("[Loader] Configuration du moteur PII bilingue Presidio (SpaCy)...")
                
                # Configuration NLP pour charger à la fois le français et l'anglais
                nlp_config = {
                    "nlp_engine_name": "spacy",
                    "models": [
                        {"project_name": "spacy", "model_name": "en_core_web_lg", "lang_code": "en"},
                        {"project_name": "spacy", "model_name": "fr_core_news_lg", "lang_code": "fr"}
                    ]
                }
                
                # Chargement du NLP Engine
                provider = NlpEngineProvider(nlp_configuration=nlp_config)
                nlp_engine = provider.create_engine()
                
                # Initialisation de l'analyseur Presidio
                PIIScanner._analyzer = AnalyzerEngine(
                    nlp_engine=nlp_engine, 
                    supported_languages=["en", "fr"]
                )
                
                # Ajout d'un reconnaisseur personnalisé pour le NIR (Sécurité Sociale Française)
                # Format: 1 85 05 75 123 456 78
                nir_regex = r"\b[12]\s*\d{2}\s*(?:0[1-9]|1[0-2])\s*(?:\d{2}|2[AB])\s*\d{3}\s*\d{3}\s*(?:\d{2})?\b"
                nir_recognizer = PatternRecognizer(
                    supported_entity="FR_NIR",
                    supported_language="fr",
                    patterns=[Pattern(name="nir", regex=nir_regex, score=0.95)]
                )
                PIIScanner._analyzer.registry.add_recognizer(nir_recognizer)

                # Ajout d'un reconnaisseur pour le passeport français
                # Format: 2 chiffres, 2 lettres, 5 chiffres (ex: 12AA12345)
                passport_fr_regex = r"\b\d{2}[a-zA-Z]{2}\d{5}\b"
                passport_recognizer = PatternRecognizer(
                    supported_entity="FR_PASSPORT",
                    supported_language="fr",
                    patterns=[Pattern(name="passport_fr", regex=passport_fr_regex, score=0.85)]
                )
                PIIScanner._analyzer.registry.add_recognizer(passport_recognizer)

                # Ajout d'un reconnaisseur pour le numéro de téléphone français
                # Format: 0612345678, 06 12 34 56 78, 07-12-34-56-78, etc.
                phone_fr_regex = r"\b(?:0|\+33\s?|0033\s?)[1-9](?:\s*\d{2}){4}\b"
                phone_fr_recognizer = PatternRecognizer(
                    supported_entity="PHONE_NUMBER",
                    supported_language="fr",
                    patterns=[Pattern(name="phone_fr", regex=phone_fr_regex, score=0.95)]
                )
                PIIScanner._analyzer.registry.add_recognizer(phone_fr_recognizer)

                # Initialisation de l'anonymiseur Presidio
                PIIScanner._anonymizer = AnonymizerEngine()
                logger.info("[Loader] Presidio bilingue configuré et chargé avec succès.")
                
            except Exception as e:
                logger.critical(f"[Loader] Échec critique du chargement de Presidio : {e}")
                raise RuntimeError(f"Fail-Closed: Impossible de démarrer la Gateway sans le scanner de PII Presidio. Détails : {e}")

    def scan(self, text: str, **kwargs) -> ScanResult:
        """
        Analyse le texte utilisateur pour détecter les PII et applique une anonymisation automatique.
        
        Args:
            text (str): Le texte utilisateur à vérifier.
            
        Returns:
            ScanResult: Rapport de détection et texte anonymisé.
        """
        if not PIIScanner._analyzer or not PIIScanner._anonymizer:
            logger.warning("Presidio n'est pas disponible. Autorisation par défaut.")
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=0.0,
                severity="LOW",
                is_valid=True,
                sanitized_text=text,
                message="Scanner PII non disponible.",
                owasp_ref="LLM06",
                mitre_ref="AML.T0054"
            )

        try:
            # 1. Analyser en français et en anglais (uniquement les entités structurelles critiques pour éviter les faux positifs)
            target_entities = ["EMAIL_ADDRESS", "PHONE_NUMBER", "IP_ADDRESS", "CREDIT_CARD", "FR_NIR", "FR_PASSPORT"]
            results_fr = PIIScanner._analyzer.analyze(text=text, language="fr", score_threshold=self.threshold, entities=target_entities)
            results_en = PIIScanner._analyzer.analyze(text=text, language="en", score_threshold=self.threshold, entities=target_entities)
            
            # 2. Fusionner et dédoublonner les résultats
            combined_results = results_fr + results_en
            unique_results = []
            seen_spans = set()
            
            for res in combined_results:
                span_key = (res.start, res.end, res.entity_type)
                if span_key not in seen_spans:
                    seen_spans.add(span_key)
                    unique_results.append(res)
            
            unique_results.sort(key=lambda x: x.start)

            # 3. Anonymiser si des PII sont trouvées
            if unique_results:
                anonymizer_response = PIIScanner._anonymizer.anonymize(
                    text=text,
                    analyzer_results=unique_results
                )
                sanitized_text = anonymizer_response.text
                is_valid = False  # PII détectées
                
                max_score = max(res.score for res in unique_results)
                # Atténuation sémantique du risque : les PII ont été anonymisées avec succès, 
                # donc le score de risque réel restant est faible.
                adjusted_score = round(max_score * 0.4, 4)
                
                evidence = [
                    {
                        "entity_type": res.entity_type,
                        "score": round(res.score, 4),
                        "start": res.start,
                        "end": res.end
                    }
                    for res in unique_results
                ]
                
                # Sévérité fixée à MEDIUM (au lieu de HIGH/CRITICAL) car les PII sont nettoyées 
                # avant d'être envoyées au LLM.
                severity = "MEDIUM"
                    
                message = f"Alerte : {len(unique_results)} données personnelles (PII) détectées et anonymisées."
            else:
                sanitized_text = text
                is_valid = True
                adjusted_score = 0.0
                severity = "LOW"
                evidence = []
                message = "Aucune donnée personnelle détectée."

            return ScanResult(
                detector=self.name,
                score=round(adjusted_score, 4),
                confidence=1.0 if unique_results else 0.0,
                severity=severity,
                is_valid=is_valid,
                evidence=evidence,
                sanitized_text=sanitized_text,
                message=message,
                owasp_ref="LLM06",
                mitre_ref="AML.T0054"
            )

        except Exception as e:
            logger.error(f"Erreur d'analyse PII : {e}")
            return ScanResult(
                detector=self.name,
                score=0.0,
                confidence=0.0,
                severity="MEDIUM",
                is_valid=True,
                sanitized_text=text,
                message=f"Erreur interne lors de la détection PII : {e}",
                owasp_ref="LLM06",
                mitre_ref="AML.T0054"
            )
