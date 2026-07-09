"""
Service Cache d'Analyse (cache.py).

Implémente un cache LRU (Least Recently Used) thread-safe en mémoire
pour stocker les résultats des scans de prompts déjà analysés.
Cela évite de solliciter plusieurs fois les modèles ML pour des requêtes identiques répétées.
Fait référence aux recommandations de performance de l'OWASP Top 10 LLM (LLM10).
"""

import hashlib
from collections import OrderedDict
from threading import Lock
from typing import List, Optional, Tuple
from loguru import logger
from app.scanners.base import ScanResult

class AnalysisCache:
    """
    Cache LRU thread-safe pour les verdicts et résultats de scan des prompts.
    """
    
    def __init__(self, max_size: int = 1000):
        self.max_size = max_size
        self.cache: OrderedDict[str, Tuple[List[ScanResult], dict]] = OrderedDict()
        self.lock = Lock()
        
    def _compute_key(self, prompt: str, active_scanners: List[str]) -> str:
        """
        Calcule une clé de cache unique basée sur le prompt et les scanners actifs.
        """
        scanners_signature = ",".join(sorted(active_scanners))
        raw_key = f"{prompt}|||{scanners_signature}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        
    def get(self, prompt: str, active_scanners: List[str]) -> Optional[Tuple[List[ScanResult], dict]]:
        """
        Récupère les résultats de scan mis en cache pour un prompt donné.
        
        Returns:
            Tuple[List[ScanResult], dict]: Les résultats et le rapport de risque, ou None si absent.
        """
        key = self._compute_key(prompt, active_scanners)
        with self.lock:
            if key in self.cache:
                # Déplacer l'élément à la fin pour marquer qu'il a été récemment utilisé
                value = self.cache.pop(key)
                self.cache[key] = value
                logger.debug(f"[Cache] Hit pour le prompt (hash: {key[:8]}...)")
                return value
        return None
        
    def set(self, prompt: str, active_scanners: List[str], scan_results: List[ScanResult], risk_report: dict):
        """
        Ajoute les résultats de scan et le rapport de risque au cache.
        """
        key = self._compute_key(prompt, active_scanners)
        with self.lock:
            if key in self.cache:
                self.cache.pop(key)
            elif len(self.cache) >= self.max_size:
                # Supprimer le premier élément (le moins récemment utilisé)
                discarded_key, _ = self.cache.popitem(last=False)
                logger.debug(f"[Cache] Éviction de l'entrée LRU: {discarded_key[:8]}...")
                
            self.cache[key] = (scan_results, risk_report)
            logger.debug(f"[Cache] Entrée ajoutée pour le prompt (hash: {key[:8]}...)")
