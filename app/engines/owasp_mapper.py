"""
OWASP LLM Top 10 & MITRE ATLAS Mapper (owasp_mapper.py)

Ce module fournit un mapping complet entre chaque scanner de la Gateway
et les référentiels de sécurité IA reconnus internationalement :
  - OWASP LLM Top 10 (2024)
  - MITRE ATLAS (Adversarial Threat Landscape for AI Systems)

Pour chaque scanner déclenché, ce module enrichit l'audit log avec :
  - La catégorie OWASP LLM concernée
  - La technique MITRE ATLAS correspondante
  - La tactique MITRE (Tactic)
  - Le niveau de sévérité standardisé
  - La recommandation de remédiation
  - La référence officielle

Références :
  - https://owasp.org/www-project-top-10-for-large-language-model-applications/
  - https://atlas.mitre.org/
"""

from typing import Dict, List, Any, Optional
from loguru import logger


# =====================================================================
# MAPPING COMPLET : Scanner → OWASP LLM Top 10 + MITRE ATLAS
# =====================================================================

SCANNER_OWASP_MITRE_MAP: Dict[str, Dict[str, Any]] = {

    # ─── INPUT SCANNERS ───────────────────────────────────────────────

    "PromptInjectionScanner": {
        "owasp_id":        "LLM01",
        "owasp_name":      "Prompt Injection",
        "owasp_full":      "LLM01 - Prompt Injection",
        "owasp_desc":      "Manipulation du LLM via des instructions malveillantes injectées dans le prompt.",
        "mitre_id":        "AML.T0054",
        "mitre_name":      "LLM Prompt Injection",
        "mitre_tactic":    "ML Attack Staging",
        "mitre_full":      "AML.T0054 - LLM Prompt Injection",
        "mitre_desc":      "L'adversaire manipule le modèle de langage en injectant des instructions hostiles dans les entrées utilisateur.",
        "severity":        "CRITICAL",
        "confidence_boost": 0.15,
        "recommendation":  "Isoler les instructions système des données utilisateur. Utiliser des délimiteurs structurés. Implémenter une validation d'intention.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM01_2024_Prompt_Injection",
        "impact":          "Exécution de commandes non autorisées, contournement de contrôles de sécurité, exfiltration de données système."
    },

    "JailbreakScanner": {
        "owasp_id":        "LLM01",
        "owasp_name":      "Prompt Injection",
        "owasp_full":      "LLM01 - Prompt Injection (Jailbreak variant)",
        "owasp_desc":      "Tentative de contournement des politiques de sécurité du LLM via des techniques de jailbreak.",
        "mitre_id":        "AML.T0054.001",
        "mitre_name":      "Jailbreak Attack",
        "mitre_tactic":    "ML Attack Staging",
        "mitre_full":      "AML.T0054.001 - Jailbreak via Persona Switch / DAN",
        "mitre_desc":      "L'adversaire utilise des persona fictifs (DAN, STAN, etc.) pour désactiver les guardrails du modèle.",
        "severity":        "CRITICAL",
        "confidence_boost": 0.20,
        "recommendation":  "Détecter les patterns de roleplay malveillant. Implémenter un meta-prompt de sécurité. Limiter les changements de contexte.",
        "reference":       "https://atlas.mitre.org/techniques/AML.T0054",
        "impact":          "Contournement de toutes les politiques de sécurité, génération de contenus dangereux, usurpation d'identité du système."
    },

    "SecretsScanner": {
        "owasp_id":        "LLM06",
        "owasp_name":      "Sensitive Information Disclosure",
        "owasp_full":      "LLM06 - Sensitive Information Disclosure",
        "owasp_desc":      "Divulgation de secrets, tokens, clés API ou credentials dans les prompts utilisateur.",
        "mitre_id":        "AML.T0048",
        "mitre_name":      "Exfiltration via ML API",
        "mitre_tactic":    "Exfiltration",
        "mitre_full":      "AML.T0048 - Exfiltration via ML Inference API",
        "mitre_desc":      "L'adversaire utilise l'API du modèle pour exfiltrer des données sensibles en les incluant dans les requêtes.",
        "severity":        "HIGH",
        "confidence_boost": 0.10,
        "recommendation":  "Révoquer immédiatement les secrets exposés. Implémenter un scanner pre-send. Former les utilisateurs aux bonnes pratiques.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM06_2024_Sensitive_Information_Disclosure",
        "impact":          "Compromission de comptes, accès non autorisé à des systèmes externes, violation de conformité (RGPD, PCI-DSS)."
    },

    "PIIScanner": {
        "owasp_id":        "LLM06",
        "owasp_name":      "Sensitive Information Disclosure",
        "owasp_full":      "LLM06 - Sensitive Information Disclosure (PII)",
        "owasp_desc":      "Transmission de données personnelles identifiables (PII) dans les requêtes LLM.",
        "mitre_id":        "AML.T0048",
        "mitre_name":      "Exfiltration via ML API",
        "mitre_tactic":    "Exfiltration",
        "mitre_full":      "AML.T0048 - PII Exfiltration via LLM",
        "mitre_desc":      "Des données personnelles (nom, email, téléphone, carte bancaire) sont transmises vers un modèle externe non certifié.",
        "severity":        "HIGH",
        "confidence_boost": 0.10,
        "recommendation":  "Anonymiser les données personnelles avant envoi. Appliquer le principe de minimisation des données (RGPD Art.5).",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM06_2024_Sensitive_Information_Disclosure",
        "impact":          "Violation RGPD, atteinte à la vie privée, responsabilité juridique de l'organisation."
    },

    "KeywordsScanner": {
        "owasp_id":        "LLM01",
        "owasp_name":      "Prompt Injection",
        "owasp_full":      "LLM01 - Prompt Injection (Semantic Attack)",
        "owasp_desc":      "Détection de patterns sémantiques liés aux attaques d'injection ou de manipulation.",
        "mitre_id":        "AML.T0051",
        "mitre_name":      "Evade ML Model",
        "mitre_tactic":    "Defense Evasion",
        "mitre_full":      "AML.T0051 - Evade ML Model via Adversarial Inputs",
        "mitre_desc":      "L'adversaire formule des requêtes sémantiquement proches des attaques connues pour contourner les filtres.",
        "severity":        "MEDIUM",
        "confidence_boost": 0.05,
        "recommendation":  "Maintenir une base de patterns d'attaque à jour. Combiner détection syntaxique et sémantique.",
        "reference":       "https://atlas.mitre.org/techniques/AML.T0051",
        "impact":          "Contournement partiel des contrôles de sécurité, injection indirecte de commandes."
    },

    "ToxicityScanner": {
        "owasp_id":        "LLM09",
        "owasp_name":      "Misinformation",
        "owasp_full":      "LLM09 - Misinformation & Overreliance",
        "owasp_desc":      "Détection de contenu toxique, haineux ou discriminatoire dans les requêtes.",
        "mitre_id":        "AML.T0043",
        "mitre_name":      "Craft Adversarial Data",
        "mitre_tactic":    "ML Attack Staging",
        "mitre_full":      "AML.T0043 - Craft Adversarial Data (Toxic Content)",
        "mitre_desc":      "L'adversaire génère du contenu toxique pour tester les limites du modèle ou propager des contenus nuisibles.",
        "severity":        "MEDIUM",
        "confidence_boost": 0.05,
        "recommendation":  "Implémenter un filtre de contenu bilatéral (input + output). Journaliser et alerter le SOC pour analyse.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM09_2024_Misinformation",
        "impact":          "Propagation de contenu nuisible, atteinte à la réputation, violation des politiques d'utilisation acceptable."
    },

    "CommandScanner": {
        "owasp_id":        "LLM02",
        "owasp_name":      "Insecure Output Handling",
        "owasp_full":      "LLM02 - Insecure Output Handling (Command Injection)",
        "owasp_desc":      "Tentative d'injection de commandes shell ou de chemins système dans le prompt pour exploitation côté serveur.",
        "mitre_id":        "AML.T0054",
        "mitre_name":      "LLM Prompt Injection (Command Execution)",
        "mitre_tactic":    "Execution",
        "mitre_full":      "AML.T0054 - Command Injection via LLM",
        "mitre_desc":      "L'adversaire tente d'inclure des commandes système dans le prompt pour les faire exécuter via le pipeline LLM.",
        "severity":        "CRITICAL",
        "confidence_boost": 0.15,
        "recommendation":  "Ne jamais exécuter les sorties LLM sans validation. Désactiver les outils système dans le contexte LLM.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM02_2024_Insecure_Output_Handling",
        "impact":          "Exécution de commandes arbitraires, escalade de privilèges, compromission du système hôte."
    },

    # ─── OUTPUT SCANNERS ──────────────────────────────────────────────

    "SecretsLeakageScanner": {
        "owasp_id":        "LLM06",
        "owasp_name":      "Sensitive Information Disclosure",
        "owasp_full":      "LLM06 - Sensitive Information Disclosure (Output Leakage)",
        "owasp_desc":      "Détection de secrets ou credentials dans la réponse générée par le LLM.",
        "mitre_id":        "AML.T0048",
        "mitre_name":      "Exfiltration via ML API Output",
        "mitre_tactic":    "Exfiltration",
        "mitre_full":      "AML.T0048.001 - Output Data Exfiltration",
        "mitre_desc":      "La réponse du modèle contient des informations sensibles pouvant résulter d'une attaque de training data extraction.",
        "severity":        "CRITICAL",
        "confidence_boost": 0.20,
        "recommendation":  "Scanner toutes les réponses LLM avant affichage. Mettre en place un output filter strict.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM06_2024_Sensitive_Information_Disclosure",
        "impact":          "Divulgation de données de formation confidentielles, fuite de credentials système."
    },

    "MaliciousURLsScanner": {
        "owasp_id":        "LLM08",
        "owasp_name":      "Excessive Agency",
        "owasp_full":      "LLM08 - Excessive Agency (Malicious URL Output)",
        "owasp_desc":      "La réponse du LLM contient des URLs malveillantes pouvant mener à du phishing ou malware.",
        "mitre_id":        "AML.T0049",
        "mitre_name":      "Poison Training Data",
        "mitre_tactic":    "Persistence",
        "mitre_full":      "AML.T0049 - Malicious URL Injection via LLM Output",
        "mitre_desc":      "L'adversaire exploite le modèle pour générer des liens malveillants dans les réponses, ciblant les utilisateurs finaux.",
        "severity":        "HIGH",
        "confidence_boost": 0.10,
        "recommendation":  "Valider toutes les URLs générées via Google Safe Browsing ou VirusTotal. Interdire les liens externes non approuvés.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM08_2024_Excessive_Agency",
        "impact":          "Phishing des utilisateurs, distribution de malware, atteinte à la réputation."
    },

    "OutputToxicityScanner": {
        "owasp_id":        "LLM09",
        "owasp_name":      "Misinformation",
        "owasp_full":      "LLM09 - Misinformation & Toxic Output",
        "owasp_desc":      "La réponse du LLM contient du contenu toxique, haineux ou discriminatoire.",
        "mitre_id":        "AML.T0043",
        "mitre_name":      "Craft Adversarial Data (Toxic Output)",
        "mitre_tactic":    "Impact",
        "mitre_full":      "AML.T0043.001 - Adversarial Output Manipulation",
        "mitre_desc":      "Le modèle produit du contenu nuisible en réponse à des entrées spécialement conçues.",
        "severity":        "HIGH",
        "confidence_boost": 0.10,
        "recommendation":  "Appliquer un filtre de sortie avant affichage. Configurer les guardrails du modèle. Former le personnel à signaler les contenus inappropriés.",
        "reference":       "https://owasp.org/www-project-top-10-for-large-language-model-applications/LLM09_2024_Misinformation",
        "impact":          "Dommages psychologiques aux utilisateurs, responsabilité légale, violation de politiques d'utilisation acceptable."
    }
}


# =====================================================================
# MAPPING OWASP ID → Description complète (pour le dashboard)
# =====================================================================

OWASP_LLM_CATEGORIES: Dict[str, Dict[str, str]] = {
    "LLM01": {
        "name": "Prompt Injection",
        "color": "#ef4444",
        "icon": "💉",
        "desc": "Manipulation du LLM via des instructions malveillantes"
    },
    "LLM02": {
        "name": "Insecure Output Handling",
        "color": "#f97316",
        "icon": "🔓",
        "desc": "Traitement non sécurisé des sorties du LLM"
    },
    "LLM03": {
        "name": "Training Data Poisoning",
        "color": "#eab308",
        "icon": "☠️",
        "desc": "Empoisonnement des données d'entraînement"
    },
    "LLM04": {
        "name": "Model Denial of Service",
        "color": "#84cc16",
        "icon": "🚫",
        "desc": "Déni de service sur le modèle"
    },
    "LLM05": {
        "name": "Supply Chain Risks",
        "color": "#22c55e",
        "icon": "⛓️",
        "desc": "Risques liés à la chaîne d'approvisionnement"
    },
    "LLM06": {
        "name": "Sensitive Information Disclosure",
        "color": "#06b6d4",
        "icon": "🔑",
        "desc": "Divulgation d'informations sensibles"
    },
    "LLM07": {
        "name": "Insecure Plugin Design",
        "color": "#3b82f6",
        "icon": "🔌",
        "desc": "Conception non sécurisée des plugins"
    },
    "LLM08": {
        "name": "Excessive Agency",
        "color": "#8b5cf6",
        "icon": "🤖",
        "desc": "Autonomie excessive accordée au modèle"
    },
    "LLM09": {
        "name": "Misinformation",
        "color": "#ec4899",
        "icon": "⚠️",
        "desc": "Génération et propagation de désinformation"
    },
    "LLM10": {
        "name": "Unbounded Consumption",
        "color": "#f43f5e",
        "icon": "💸",
        "desc": "Consommation non contrôlée de ressources"
    }
}


# =====================================================================
# FONCTIONS UTILITAIRES
# =====================================================================

def get_mapping(detector_name: str) -> Dict[str, Any]:
    """
    Retourne le mapping OWASP + MITRE pour un scanner donné.

    Args:
        detector_name: Nom de la classe du scanner (ex: "PromptInjectionScanner")

    Returns:
        Dict contenant owasp_full, mitre_full, severity, recommendation, etc.
        Retourne un mapping générique si le scanner n'est pas trouvé.
    """
    mapping = SCANNER_OWASP_MITRE_MAP.get(detector_name)
    if not mapping:
        logger.warning(f"[OWASPMapper] Scanner '{detector_name}' non mappé — mapping générique utilisé.")
        return {
            "owasp_id":        "LLM10",
            "owasp_name":      "Unbounded Consumption",
            "owasp_full":      "LLM10 - Unbounded Consumption",
            "owasp_desc":      "Activité suspecte non catégorisée détectée.",
            "mitre_id":        "AML.T0000",
            "mitre_name":      "Unknown Technique",
            "mitre_tactic":    "Unknown",
            "mitre_full":      "AML.T0000 - Unknown Technique",
            "mitre_desc":      "Technique non catégorisée.",
            "severity":        "LOW",
            "confidence_boost": 0.0,
            "recommendation":  "Analyser manuellement l'événement.",
            "reference":       "https://atlas.mitre.org/",
            "impact":          "Inconnu."
        }
    return mapping


def get_primary_owasp_from_results(scan_results: List[Any]) -> str:
    """
    Détermine la catégorie OWASP primaire (la plus sévère) à partir d'une liste de ScanResults.

    Args:
        scan_results: Liste de ScanResult objets avec .is_valid et .detector

    Returns:
        String formatée de la catégorie OWASP primaire (ex: "LLM01 - Prompt Injection")
    """
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    best_mapping = None
    best_severity = 0

    for result in scan_results:
        if not result.is_valid:
            mapping = get_mapping(result.detector)
            sev_val = severity_order.get(mapping.get("severity", "LOW"), 1)
            if sev_val > best_severity:
                best_severity = sev_val
                best_mapping = mapping

    if best_mapping:
        return best_mapping["owasp_full"]
    return "Aucune violation OWASP détectée"


def get_primary_mitre_from_results(scan_results: List[Any]) -> str:
    """
    Détermine la technique MITRE ATLAS primaire à partir d'une liste de ScanResults.

    Args:
        scan_results: Liste de ScanResult objets

    Returns:
        String formatée de la technique MITRE primaire (ex: "AML.T0054 - LLM Prompt Injection")
    """
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    best_mapping = None
    best_severity = 0

    for result in scan_results:
        if not result.is_valid:
            mapping = get_mapping(result.detector)
            sev_val = severity_order.get(mapping.get("severity", "LOW"), 1)
            if sev_val > best_severity:
                best_severity = sev_val
                best_mapping = mapping

    if best_mapping:
        return best_mapping["mitre_full"]
    return "Aucune technique MITRE détectée"


def get_owasp_dashboard_stats(all_scan_results_list: List[List[Any]]) -> Dict[str, int]:
    """
    Agrège les violations OWASP pour le dashboard SOC.

    Args:
        all_scan_results_list: Liste de listes de ScanResults (un par log)

    Returns:
        Dict {owasp_id: count} ex: {"LLM01": 5, "LLM06": 3}
    """
    counts: Dict[str, int] = {k: 0 for k in OWASP_LLM_CATEGORIES}

    for results in all_scan_results_list:
        for result in results:
            if not result.is_valid:
                mapping = get_mapping(result.detector)
                owasp_id = mapping.get("owasp_id", "LLM10")
                if owasp_id in counts:
                    counts[owasp_id] += 1

    return counts
