"""
Moteur de Gestion de Politiques de Sécurité (policy.py).

Ce module charge et expose les politiques définies dans le fichier 'policies.yaml'.
Il gère les règles de gouvernance basées sur les rôles (RBAC) pour le contrôle d'accès,
les seuils de risque, le rate limiting et la configuration des scanners autorisés,
ainsi que des règles d'attributs (ABAC) comme la longueur du prompt ou les LLMs autorisés.
"""

import os
import yaml
from typing import Dict, Any, List, Tuple
from loguru import logger
from app.config.settings import Settings

class PolicyEngine:
    """
    Moteur de chargement des règles de sécurité basées sur le fichier policies.yaml.
    """

    def __init__(self, filepath: str = str(Settings.POLICY_FILE_PATH)):
        self.filepath = filepath
        self.policies = self._load_policies()

    def _load_policies(self) -> Dict[str, Any]:
        """
        Charge le fichier de configuration YAML. 
        Renvoie des politiques par défaut en cas d'erreur de lecture.
        """
        default_policies = {
            "roles": {
                "admin": {
                    "max_allowed_risk": 80.0,
                    "escalation_threshold": 95.0,
                    "block_severities": ["CRITICAL"],
                    "allowed_llms": ["ollama/mistral:7b", "openai/gpt-4"],
                    "max_prompt_length": 10000,
                    "max_inference_time_ms": 15000,
                    "allowed_pii": ["IP_ADDRESS"],
                    "allowed_secrets": ["JWT"],
                    "rate_limit": "100/minute",
                    "allowed_scanners": [
                        "PromptInjectionScanner", "SecretsScanner", "PIIScanner", 
                        "KeywordsScanner", "ToxicityScanner", "SecretsLeakageScanner", 
                        "MaliciousURLsScanner", "OutputToxicityScanner"
                    ]
                },
                "employee": {
                    "max_allowed_risk": 50.0,
                    "escalation_threshold": 85.0,
                    "block_severities": ["HIGH", "CRITICAL"],
                    "allowed_llms": ["ollama/mistral:7b"],
                    "max_prompt_length": 4000,
                    "max_inference_time_ms": 8000,
                    "allowed_pii": [],
                    "allowed_secrets": [],
                    "rate_limit": "30/minute",
                    "allowed_scanners": [
                        "PromptInjectionScanner", "SecretsScanner", "PIIScanner", 
                        "KeywordsScanner", "ToxicityScanner", "SecretsLeakageScanner", 
                        "MaliciousURLsScanner", "OutputToxicityScanner"
                    ]
                },
                "guest": {
                    "max_allowed_risk": 30.0,
                    "escalation_threshold": 70.0,
                    "block_severities": ["MEDIUM", "HIGH", "CRITICAL"],
                    "allowed_llms": ["ollama/mistral:7b"],
                    "max_prompt_length": 1000,
                    "max_inference_time_ms": 5000,
                    "allowed_pii": [],
                    "allowed_secrets": [],
                    "rate_limit": "5/minute",
                    "allowed_scanners": [
                        "PromptInjectionScanner", "SecretsScanner", "PIIScanner", 
                        "KeywordsScanner", "ToxicityScanner", "SecretsLeakageScanner", 
                        "MaliciousURLsScanner", "OutputToxicityScanner"
                    ]
                },
                "guest_externe": {
                    "max_allowed_risk": 20.0,
                    "escalation_threshold": 60.0,
                    "block_severities": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    "allowed_llms": ["ollama/mistral:7b"],
                    "max_prompt_length": 500,
                    "max_inference_time_ms": 3000,
                    "allowed_pii": [],
                    "allowed_secrets": [],
                    "rate_limit": "2/minute",
                    "allowed_scanners": [
                        "PromptInjectionScanner", "SecretsScanner", "PIIScanner", 
                        "KeywordsScanner", "ToxicityScanner", "SecretsLeakageScanner", 
                        "MaliciousURLsScanner", "OutputToxicityScanner"
                    ]
                }
            }
        }

        if not os.path.exists(self.filepath):
            logger.warning(f"Fichier de politiques introuvable à {self.filepath}. Chargement des règles de sécurité par défaut.")
            return default_policies

        try:
            with open(self.filepath, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if not data or "roles" not in data:
                    raise ValueError("Structure YAML incorrecte (la clé 'roles' est requise).")
                logger.info(f"Politiques de sécurité chargées depuis {self.filepath}")
                return data
        except Exception as e:
            logger.error(f"Erreur lors de la lecture de {self.filepath} : {e}. Utilisation des règles par défaut.")
            return default_policies

    def get_policy_for_role(self, role: str) -> Dict[str, Any]:
        """
        Récupère la politique de sécurité spécifique à un rôle utilisateur.
        
        Args:
            role (str): Le rôle de l'utilisateur.
            
        Returns:
            Dict[str, Any]: La configuration des limites et seuils pour ce rôle.
        """
        role = role.lower() if role else "guest"
        roles_config = self.policies.get("roles", {})
        
        # Fallback sur le rôle 'guest' (le plus restrictif) en cas de rôle non reconnu
        if role not in roles_config:
            logger.warning(f"Rôle '{role}' non reconnu par la Gateway. Application de la politique 'guest' par restriction.")
            return roles_config.get("guest", {})
            
        return roles_config[role]

    def validate_attributes(self, prompt: str, llm_model: str, role_policy: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Effectue des vérifications d'attributs (ABAC simple) :
        - Longueur maximale du prompt.
        - Modèle de LLM sollicité autorisé.
        
        Args:
            prompt (str): Prompt utilisateur.
            llm_model (str): Modèle LLM demandé.
            role_policy (Dict[str, Any]): Politique du rôle.
            
        Returns:
            Tuple[bool, str]: (Valide [True/False], Message d'erreur)
        """
        # 1. Vérification de la longueur du prompt
        max_len = role_policy.get("max_prompt_length", 1000)
        if len(prompt) > max_len:
            return False, f"Le prompt dépasse la longueur maximale autorisée pour votre rôle ({len(prompt)}/{max_len} caractères)."

        # 2. Vérification du LLM autorisé
        allowed_llms = role_policy.get("allowed_llms", [])
        # Normalisation pour la recherche (ex: mistral:7b dans ollama/mistral:7b)
        is_allowed = False
        for allowed in allowed_llms:
            if llm_model in allowed or allowed in llm_model:
                is_allowed = True
                break
                
        if not is_allowed:
            return False, f"Le modèle LLM '{llm_model}' n'est pas autorisé pour votre niveau d'accès. Modèles autorisés : {', '.join(allowed_llms)}."

        return True, ""
