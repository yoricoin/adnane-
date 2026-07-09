"""
Taxonomie DLP (taxonomy.py).

Définit la classification de sensibilité des données et associe
les types d'entités sensibles (PII, secrets, financiers) à des niveaux de risque.
Fait référence aux concepts de gouvernance de données de l'OWASP Top 10 LLM (LLM06: Sensitive Information Disclosure).
"""

from enum import Enum

class SensitivityLevel(str, Enum):
    """
    Niveaux de classification de sensibilité de l'information.
    """
    PUBLIC = "PUBLIC"                               # Sans restriction (ex: salutations)
    INTERNAL = "INTERNAL"                           # Usage interne uniquement
    CONFIDENTIAL = "CONFIDENTIAL"                   # Sensible (PII, informations financières courantes)
    STRICTLY_CONFIDENTIAL = "STRICTLY_CONFIDENTIAL" # Critique (secrets d'API, clés cryptographiques, secrets d'affaires)

# Catégories de données reconnues par le DLP
class DataCategory(str, Enum):
    PII = "PII"                                     # Données personnelles nominatives
    FINANCIAL = "FINANCIAL"                         # Cartes bancaires, IBAN
    MEDICAL = "MEDICAL"                             # Numéro de sécurité sociale (NIR)
    SECRET = "SECRET"                               # Clés d'API, passwords
    CORPORATE_SECRET = "CORPORATE_SECRET"           # Informations confidentielles d'entreprise

# Table de correspondance : Détecteur / Entité -> Niveau de Sensibilité
ENTITY_SENSITIVITY_MAP = {
    # PII
    "PERSON": SensitivityLevel.CONFIDENTIAL,
    "EMAIL_ADDRESS": SensitivityLevel.CONFIDENTIAL,
    "PHONE_NUMBER": SensitivityLevel.CONFIDENTIAL,
    "IP_ADDRESS": SensitivityLevel.INTERNAL,
    "LOCATION": SensitivityLevel.INTERNAL,
    
    # Financial
    "CREDIT_CARD": SensitivityLevel.CONFIDENTIAL,
    "IBAN_CODE": SensitivityLevel.CONFIDENTIAL,
    
    # Medical / Gov ID
    "FR_NIR": SensitivityLevel.STRICTLY_CONFIDENTIAL,
    
    # Secrets (Always strictly confidential)
    "API_KEY": SensitivityLevel.STRICTLY_CONFIDENTIAL,
    "SECRET_KEY": SensitivityLevel.STRICTLY_CONFIDENTIAL,
    "PASSWORD": SensitivityLevel.STRICTLY_CONFIDENTIAL,
    "PRIVATE_KEY": SensitivityLevel.STRICTLY_CONFIDENTIAL,
    "JWT_TOKEN": SensitivityLevel.STRICTLY_CONFIDENTIAL
}

def get_sensitivity_for_entity(entity_type: str) -> SensitivityLevel:
    """
    Retourne le niveau de sensibilité d'une entité détectée.
    """
    return ENTITY_SENSITIVITY_MAP.get(entity_type.upper(), SensitivityLevel.INTERNAL)
