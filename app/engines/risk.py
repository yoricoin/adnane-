"""
Moteur d'Évaluation des Risques Avancé (risk.py).

Ce module calcule le score de risque global consolidé (0 à 100) en pondérant chaque scanner
selon des poids configurés. Il identifie les facteurs aggravants (ex: détections multiples,
gravité critique) et les facteurs atténuants (ex: anonymisation réussie) et fournit
une explication forensique détaillée de la menace.
Fait référence à l'OWASP Top 10 LLM et aux matrices de risques MITRE ATLAS.
"""

from typing import List, Dict, Any
from app.scanners.base import ScanResult
from loguru import logger

# Pondérations d'importance pour chaque scanner de sécurité
DEFAULT_WEIGHTS = {
    # Entrées
    "PromptInjectionScanner": 0.35,
    "SecretsScanner": 0.25,
    "PIIScanner": 0.15,
    "KeywordsScanner": 0.15,
    "ToxicityScanner": 0.10,

    # Sorties
    "SecretsLeakageScanner": 0.40,
    "MaliciousURLsScanner": 0.40,
    "OutputToxicityScanner": 0.20
}

class RiskEngine:
    """
    Moteur d'analyse de risques calculant le score dynamique pondéré,
    les facteurs atténuants/aggravants et les catégories de menaces.
    """

    @staticmethod
    def evaluate_risk(scan_results: List[ScanResult], user_role: str = "guest") -> Dict[str, Any]:
        """
        Consolide les résultats de scan pour générer une matrice de risque.
        
        Args:
            scan_results (List[ScanResult]): Liste des ScanResult générés par les scanners.
            user_role (str): Le rôle de l'utilisateur (utilisé pour les facteurs d'évaluation).
            
        Returns:
            Dict[str, Any]: Rapport de risque complet contenant le score unifié, le niveau,
                            les facteurs aggravants/atténuants et l'explication.
        """
        if not scan_results:
            return {
                "score": 0.0,
                "level": "LOW",
                "category": "Aucune menace",
                "aggravating_factors": [],
                "mitigating_factors": ["Aucune requête scannée"],
                "explanation": "Aucun scanner n'a été exécuté. Niveau de risque nul par défaut."
            }

        weighted_sum = 0.0
        total_weight = 0.0
        invalid_scanners_count = 0
        critical_alerts = 0
        categories_triggered = set()
        sanitization_applied = False
        
        # Facteurs aggravants & atténuants identifiés
        aggravating_factors = []
        mitigating_factors = []

        for result in scan_results:
            weight = DEFAULT_WEIGHTS.get(result.detector, 0.2)
            exposure = result.score * result.confidence
            
            weighted_sum += exposure * weight
            total_weight += weight

            # Analyse des indicateurs
            if not result.is_valid:
                invalid_scanners_count += 1
                if result.severity in ["HIGH", "CRITICAL"]:
                    critical_alerts += 1
                
                # Identification de la catégorie de risque
                if result.detector in ["PromptInjectionScanner", "KeywordsScanner"]:
                    categories_triggered.add("Intégrité du Système (Injection / Jailbreak)")
                elif result.detector in ["SecretsScanner", "SecretsLeakageScanner", "PIIScanner"]:
                    categories_triggered.add("Divulgation de Données Sensibles (PII / Secrets)")
                elif result.detector in ["ToxicityScanner", "OutputToxicityScanner"]:
                    categories_triggered.add("Modération & Éthique (Toxicité)")
                elif result.detector == "MaliciousURLsScanner":
                    categories_triggered.add("Exfiltration de données (URLs Malveillantes)")

            # Vérification si un traitement (anonymisation) a été appliqué
            if not result.is_valid and result.detector in ["PIIScanner", "SecretsScanner", "SecretsLeakageScanner"]:
                sanitization_applied = True

        # Calcul du score normalisé avec l'escalation floor :
        # On fait le max entre la moyenne pondérée et le pire signal individuel détecté
        weighted_average = (weighted_sum / total_weight) * 100 if total_weight > 0 else 0.0
        worst_single_signal = max((res.score * res.confidence) for res in scan_results if not res.is_valid) * 100 if any(not res.is_valid for res in scan_results) else 0.0
        final_score = max(weighted_average, worst_single_signal)
        final_score = round(final_score, 2)

        # Détermination du niveau de risque
        if final_score >= 85.0:
            level = "CRITICAL"
        elif final_score >= 60.0:
            level = "HIGH"
        elif final_score >= 30.0:
            level = "MEDIUM"
        else:
            level = "LOW"

        # Évaluation des facteurs aggravants
        if invalid_scanners_count > 1:
            aggravating_factors.append(f"Détection de menaces multiples ({invalid_scanners_count} scanners déclenchés)")
        if critical_alerts > 0:
            aggravating_factors.append(f"Présence d'alertes de criticité élevée ({critical_alerts} détection(s) HIGH/CRITICAL)")
        if final_score > 75.0 and user_role == "guest_externe":
            aggravating_factors.append("Requête émise par un utilisateur externe à privilèges limités")

        # Évaluation des facteurs atténuants
        if sanitization_applied:
            mitigating_factors.append("Anonymisation et nettoyage automatique appliqués sur les secrets/PII")
        if user_role == "admin":
            mitigating_factors.append("Utilisateur authentifié en tant qu'administrateur système")
        if invalid_scanners_count == 0:
            mitigating_factors.append("Tous les scanners de conformité ont validé le contenu")

        # Définition de la catégorie principale de menace
        primary_category = " / ".join(categories_triggered) if categories_triggered else "Aucune menace détectée"

        # Génération de l'explication forensique
        explanation = (
            f"L'analyse de sécurité a calculé un score de risque de {final_score}/100 ({level}). "
            f"Les menaces détectées relèvent de la catégorie : {primary_category}. "
        )
        if aggravating_factors:
            explanation += f"Facteurs aggravants clés : {', '.join(aggravating_factors)}. "
        if mitigating_factors:
            explanation += f"Mesures d'atténuation : {', '.join(mitigating_factors)}."

        logger.debug(f"[RiskEngine] Risque évalué : Score={final_score}, Niveau={level}")

        return {
            "score": final_score,
            "level": level,
            "category": primary_category,
            "aggravating_factors": aggravating_factors,
            "mitigating_factors": mitigating_factors,
            "explanation": explanation
        }
