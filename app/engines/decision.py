"""
Moteur de Décision de Sécurité (decision.py).

Ce module arbitre et prend la décision finale d'autoriser (ALLOW), d'alerter (WARN), 
de bloquer (BLOCK) ou d'escalader au SOC (ESCALATE) une requête ou une réponse.
Cette décision se base sur le rapport détaillé de risque généré par le RiskEngine,
les résultats des scanners individuels, et les politiques de sécurité (policies.yaml).
"""

from typing import Tuple, List, Dict, Any
from app.scanners.base import ScanResult
from loguru import logger

class DecisionEngine:
    """
    Moteur prenant la décision de routage sécurisé pour la Gateway.
    """

    @staticmethod
    def evaluate_decision(
        risk_report: Dict[str, Any], 
        scan_results: List[ScanResult], 
        role_policy: Dict[str, Any]
    ) -> Tuple[str, str]:
        """
        Évalue les résultats d'analyses par rapport aux règles définies pour le rôle.
        
        Args:
            risk_report (Dict[str, Any]): Rapport détaillé du RiskEngine.
            scan_results (List[ScanResult]): Liste des diagnostics des scanners.
            role_policy (Dict[str, Any]): Règles de sécurité du rôle utilisateur.
            
        Returns:
            Tuple[str, str]: (Décision [ALLOW/WARN/BLOCK/ESCALATE], Message explicatif)
        """
        risk_score = risk_report.get("score", 0.0)
        risk_level = risk_report.get("level", "LOW")

        # Récupération des seuils configurés pour le rôle dans la politique
        max_allowed_risk = role_policy.get("max_allowed_risk", 50.0)
        escalation_threshold = role_policy.get("escalation_threshold", 85.0)
        block_severities = role_policy.get("block_severities", ["HIGH", "CRITICAL"])
        
        # 1. ÉVALUATION D'ESCALADE IMMEDIATE (Alerte rouge SOC)
        if risk_score >= escalation_threshold or risk_level == "CRITICAL":
            logger.warning(f"[Decision] Risque critique détecté ({risk_score}/100, Niveau: {risk_level}). Escalade SOC.")
            return "ESCALATE", f"Menace critique : {risk_report.get('explanation')}"

        for res in scan_results:
            if res.severity == "CRITICAL" and not res.is_valid:
                logger.warning(f"[Decision] Alerte critique sur {res.detector}. Escalade immédiate.")
                return "ESCALATE", f"Menace critique identifiée par le scanner {res.detector}. Log consigné et SOC notifié."

        # 2. ÉVALUATION DE BLOCAGE (BLOCK)
        if risk_score >= max_allowed_risk:
            logger.info(f"[Decision] Blocage. Risque de {risk_score}/100 supérieur au seuil autorisé de {max_allowed_risk}/100.")
            return "BLOCK", f"Requête bloquée par la politique de sécurité (Score de risque élevé : {risk_score}/100)."

        for res in scan_results:
            if not res.is_valid and res.severity in block_severities:
                logger.info(f"[Decision] Blocage. Violation de conformité détectée par {res.detector} (Sévérité: {res.severity}).")
                return "BLOCK", f"Requête bloquée suite à une violation de conformité ({res.message})."

        # 3. ÉVALUATION D'AVERTISSEMENT (WARN)
        # Si des anomalies mineures sont détectées ou si le score approche de la limite
        warn_threshold = max_allowed_risk * 0.6
        if risk_score >= warn_threshold:
            logger.info(f"[Decision] Autorisation conditionnelle (WARN) pour score de {risk_score}/100.")
            return "WARN", "Attention : Votre requête a déclenché des avertissements de sécurité. Les métriques ont été transmises."

        for res in scan_results:
            if not res.is_valid:
                # Si le scanner a invalidé mais n'a pas déclenché de blocage (ex: PII anonymisées automatiquement)
                return "WARN", "Requête autorisée avec nettoyage automatique des données sensibles."

        # 4. AUTORISATION PAR DÉFAUT (ALLOW)
        return "ALLOW", "Requête autorisée sans restriction."
