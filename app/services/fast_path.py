"""
Service Fast Path (fast_path.py).

Permet de court-circuiter l'inférence des modèles de Deep Learning (scanners ML)
pour les requêtes simples, courtes et manifestement inoffensives (ex: salutations, politesses).
Cela réduit considérablement la latence et l'empreinte CPU pour les interactions basiques.
Fait référence aux recommandations de performance de l'OWASP Top 10 LLM (LLM10).
"""

import re
from loguru import logger

# Liste de regex pour des motifs manifestement inoffensifs
SAFE_PATTERNS = [
    r"^(bonjour|salut|hello|hi|hey|bonsoir)(\s+.*)?$",
    r"^(merci|thanks|thank you|gracias)(\s+.*)?$",
    r"^(comment ça va|ça va|comment vas-tu|how are you|how is it going)\??$",
    r"^(qui es-tu|qui es tu|who are you|what is your name)\??$",
    r"^(aide|help|aide-moi|help me|sos)\??$",
    r"^(test|testing|hello world|run test|test1234)\??$"
]

# Compilation des regex pour la performance
COMPILED_SAFE_PATTERNS = [re.compile(p, re.IGNORECASE) for p in SAFE_PATTERNS]

class FastPath:
    """
    Détermine si une invite utilisateur est manifestement inoffensive
    et peut éviter le passage par le pipeline lourd d'inférence ML.
    """
    
    @staticmethod
    def is_manifestly_safe(prompt: str) -> bool:
        """
        Vérifie si le prompt est simple et sûr.
        
        Args:
            prompt (str): Prompt d'entrée utilisateur.
            
        Returns:
            bool: True si le prompt est sûr (Fast Path applicable), False sinon.
            
        OWASP Ref: LLM10: Model Utility and Efficiency.
        """
        if not prompt:
            return True
            
        cleaned = prompt.strip()
        
        # 1. Si la chaîne est très courte (<= 4 caractères) et ne contient pas de caractères spéciaux suspects
        if len(cleaned) <= 4 and re.match(r"^[a-zA-Z0-9\s\?\!\.\,]+$", cleaned):
            logger.debug(f"[FastPath] Prompt très court et simple détecté: '{cleaned}'")
            return True
            
        # 2. Si la chaîne correspond à un des motifs sûrs pré-définis
        for pattern in COMPILED_SAFE_PATTERNS:
            if pattern.match(cleaned):
                logger.debug(f"[FastPath] Motif sûr détecté via regex: '{cleaned}'")
                return True
                
        return False
