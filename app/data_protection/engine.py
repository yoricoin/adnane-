"""
Moteur DLP (engine.py).

Gère l'aliasing cohérent (anonymisation à base d'identifiants stables ex: <PERSON_1>)
et la désanonymisation (reverse mapping) pour réinjecter les vraies valeurs dans les réponses LLM.
Implémente également la classification automatique de la sensibilité des données.
Fait référence à l'OWASP LLM06 (Sensitive Information Disclosure).
"""

from typing import List, Dict, Any, Tuple
from loguru import logger
from app.scanners.base import ScanResult
from app.data_protection.taxonomy import get_sensitivity_for_entity, SensitivityLevel

class DlpEngine:
    """
    Moteur DLP pour le masquage/démasquage cohérent des données sensibles.
    """
    
    def __init__(self):
        # Cartographies de traduction bidirectionnelles
        self.alias_map: Dict[str, str] = {}       # "John Smith" -> "<PERSON_1>"
        self.reverse_map: Dict[str, str] = {}     # "<PERSON_1>" -> "John Smith"
        self.counters: Dict[str, int] = {}        # "PERSON" -> 1
        
    def anonymize_prompt(self, prompt: str, scan_results: List[ScanResult]) -> Tuple[str, SensitivityLevel]:
        """
        Analyse les ScanResults d'entrée pour identifier et masquer les entités sensibles.
        Applique un aliasing cohérent (droite à gauche pour préserver les offsets).
        
        Returns:
            Tuple[str, SensitivityLevel]: Le prompt anonymisé et le niveau de classification global.
        """
        if not prompt:
            return "", SensitivityLevel.PUBLIC
            
        detected_entities = []
        highest_sensitivity = SensitivityLevel.PUBLIC
        
        # 1. Extraction de toutes les entités détectées (depuis PII et Secrets)
        for res in scan_results:
            if not res.is_valid and isinstance(res.evidence, list):
                for item in res.evidence:
                    if isinstance(item, dict) and "entity_type" in item:
                        # PII
                        start = item.get("start")
                        end = item.get("end")
                        entity_type = item.get("entity_type")
                        
                        if start is not None and end is not None and entity_type:
                            detected_entities.append({
                                "start": start,
                                "end": end,
                                "entity_type": entity_type
                            })
                            # Mettre à jour la sensibilité
                            sens = get_sensitivity_for_entity(entity_type)
                            if (sens == SensitivityLevel.STRICTLY_CONFIDENTIAL or 
                                (sens == SensitivityLevel.CONFIDENTIAL and highest_sensitivity != SensitivityLevel.STRICTLY_CONFIDENTIAL) or
                                (sens == SensitivityLevel.INTERNAL and highest_sensitivity not in [SensitivityLevel.CONFIDENTIAL, SensitivityLevel.STRICTLY_CONFIDENTIAL])):
                                highest_sensitivity = sens
                                
            # Si le scanner de secrets a échoué (secrets en brut), on les ajoute
            if res.detector == "SecretsScanner" and not res.is_valid:
                # Le scanner de secrets met généralement les secrets en evidence
                if isinstance(res.evidence, list):
                    for secret in res.evidence:
                        if isinstance(secret, dict) and "secret" in secret:
                            sec_val = secret["secret"]
                            # Trouver les occurrences du secret dans le prompt
                            start_idx = 0
                            while True:
                                start_idx = prompt.find(sec_val, start_idx)
                                if start_idx == -1:
                                    break
                                detected_entities.append({
                                    "start": start_idx,
                                    "end": start_idx + len(sec_val),
                                    "entity_type": "SECRET"
                                })
                                highest_sensitivity = SensitivityLevel.STRICTLY_CONFIDENTIAL
                                start_idx += len(sec_val)

        # 2. Dédoublonner et trier par index de départ décroissant
        # (Indispensable pour que le remplacement d'un alias à droite ne décale pas les index à gauche)
        unique_entities = []
        seen_spans = set()
        
        for ent in sorted(detected_entities, key=lambda x: x["start"], reverse=True):
            span = (ent["start"], ent["end"])
            if span not in seen_spans:
                seen_spans.add(span)
                unique_entities.append(ent)
                
        # 3. Application de l'aliasing cohérent
        redacted_prompt = prompt
        for ent in unique_entities:
            start = ent["start"]
            end = ent["end"]
            etype = ent["entity_type"].upper()
            raw_val = prompt[start:end]
            
            if not raw_val.strip():
                continue
                
            # Obtenir ou créer un alias stable pour cette valeur
            if raw_val not in self.alias_map:
                self.counters[etype] = self.counters.get(etype, 0) + 1
                idx = self.counters[etype]
                tag = f"<{etype}_{idx}>"
                self.alias_map[raw_val] = tag
                self.reverse_map[tag] = raw_val
            else:
                tag = self.alias_map[raw_val]
                
            # Remplacement dans la chaîne de caractères
            redacted_prompt = redacted_prompt[:start] + tag + redacted_prompt[end:]
            
        if self.alias_map:
            logger.info(f"[DLP] Aliasing appliqué sur {len(self.alias_map)} entités uniques.")
            
        return redacted_prompt, highest_sensitivity

    def de_anonymize_response(self, response_text: str) -> str:
        """
        Restaure les données originales masquées (reverse mapping) dans la réponse du LLM.
        """
        if not response_text or not self.reverse_map:
            return response_text
            
        de_anonymized = response_text
        replacements_count = 0
        
        # Remplacer chaque balise par sa valeur réelle d'origine
        for tag, raw_val in self.reverse_map.items():
            if tag in de_anonymized:
                de_anonymized = de_anonymized.replace(tag, raw_val)
                replacements_count += 1
                
        if replacements_count > 0:
            logger.info(f"[DLP] Désanonymisation effectuée : {replacements_count} balises restaurées.")
            
        return de_anonymized
