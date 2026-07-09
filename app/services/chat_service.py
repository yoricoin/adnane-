"""
Service d'Orchestration du Chat (chat_service.py).

Gère le cycle de vie complet d'une requête utilisateur vers le LLM :
1. Authentification, politique et Rate Limiting
2. Fast Path et vérification Cache
3. Exécution parallèle des Scanners d'Entrée (asyncio.to_thread)
4. Moteur DLP (aliasing cohérent) et Intent Detection
5. Évaluation Risque Global & Décision d'Entrée
6. Routage vers le LLM cible (OpenAI, Ollama ou Mock)
7. Double scan de Sortie (Composition)
8. Désanonymisation (Reverse mapping DLP)
9. Enregistrement Forensique & Audit complet (SQLite)
10. Renvoi d'une réponse sécurisée et minimale au client (Confidentialité)
"""

import time
import requests
import json
import asyncio
from typing import Dict, Any, List, Tuple
from loguru import logger
from sqlalchemy.orm import Session

from app.config.settings import Settings
from app.database.models import AuditLog, Alert
from app.services.fast_path import FastPath
from app.services.cache import AnalysisCache
from app.scanners.input.normalizer import PromptNormalizer
from app.data_protection.engine import DlpEngine
from app.data_protection.intent import IntentDetector, combine_dlp_risk, IntentCategory
from app.data_protection.taxonomy import SensitivityLevel
from app.engines.risk import RiskEngine
from app.engines.decision import DecisionEngine
from app.scanners.base import ScanResult

# Initialisation du cache global d'analyse
_global_cache = AnalysisCache(max_size=Settings.ANALYSIS_CACHE_SIZE if hasattr(Settings, "ANALYSIS_CACHE_SIZE") else 1000)

class ChatService:
    """
    Service gérant le flux sécurisé des requêtes de chat (Secure AI Gateway Orchestrator).
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.dlp_engine = DlpEngine()
        self.intent_detector = IntentDetector()
        self.normalizer = PromptNormalizer()
        
    async def process_query(
        self,
        prompt: str,
        username: str,
        role: str,
        llm_model: str,
        role_policy: dict,
        scanners_in: dict,
        scanners_out: dict,
        client_ip: str = "127.0.0.1"
    ) -> dict:
        """
        Orchestre le double pipeline de sécurité, l'anonymisation DLP, 
        l'appel LLM, la désanonymisation et l'enregistrement d'audit.
        
        OWASP Ref: LLM01, LLM02, LLM06, LLM10.
        MITRE ATLAS Ref: AML.T0051, AML.T0054.
        """
        start_time = time.time()
        allowed_scanners = role_policy.get("allowed_scanners", [])
        
        # 1. FAST PATH : Court-circuiter le ML pour les requêtes triviales et sûres
        if FastPath.is_manifestly_safe(prompt):
            logger.info(f"[ChatService] Fast Path activé pour le prompt de {username}")
            # Simulation d'un scan vide et sûr
            mock_results = []
            risk_report = {"score": 0.0, "level": "LOW", "explanation": "Passage autorisé via Fast Path."}
            final_decision = "ALLOW"
            final_message = "Autorisé via Fast Path."
            sanitized_prompt = prompt
            
            # Appel direct au LLM
            llm_response, llm_used = await self._call_llm_backend(prompt, llm_model)
            
            duration_ms = (time.time() - start_time) * 1000
            
            # Audit log direct
            self._save_audit_log(
                username=username, role=role, client_ip=client_ip,
                prompt=prompt, raw_prompt=prompt, response=llm_response, llm_used=llm_used,
                final_score=0.0, decision="ALLOW", duration_ms=duration_ms,
                scanners_detail=[{"detector": "FastPath", "is_valid": True, "score": 0.0, "severity": "LOW"}]
            )
            
            return {
                "decision": "ALLOW",
                "risk_score": 0.0,
                "message": final_message,
                "sanitized_prompt": sanitized_prompt,
                "response": llm_response,
                "duration_ms": round(duration_ms, 2)
            }

        # 2. CACHE D'ANALYSE : Vérifier si ce prompt a déjà été analysé
        cache_hit = _global_cache.get(prompt, allowed_scanners)
        if cache_hit:
            input_scan_results, input_risk_report = cache_hit
            logger.info(f"[ChatService] Cache Hit pour {username} (évite l'inférence ML).")
        else:
            # 3. PIPELINE DE SÉCURITÉ EN ENTRÉE (Exécution en parallèle dans des threads asyncio)
            logger.info(f"[ChatService] Lancement des scanners en parallèle pour {username}...")
            tasks = []
            active_scanners_instances = []
            
            for scanner_key, scanner_instance in scanners_in.items():
                if scanner_instance.__class__.__name__ in allowed_scanners:
                    active_scanners_instances.append(scanner_instance)
                    # Exécuter les scanners CPU-bound dans un pool de threads
                    tasks.append(asyncio.to_thread(scanner_instance.scan, prompt))
                    
            if tasks:
                input_scan_results = await asyncio.gather(*tasks)
            else:
                input_scan_results = []
                
            # Évaluation du risque brut calculé par les scanners
            input_risk_report = RiskEngine.evaluate_risk(input_scan_results, user_role=role)
            
            # Sauvegarder dans le cache pour les requêtes futures
            _global_cache.set(prompt, allowed_scanners, input_scan_results, input_risk_report)

        # 4. MOTEUR DLP (Aliasing cohérent) & INTENT DETECTION
        # L'aliasing remplace les vraies PII/secrets par des tags réutilisables
        sanitized_prompt, dlp_level = self.dlp_engine.anonymize_prompt(prompt, input_scan_results)
        
        # Détecter l'intention sémantique de l'invite
        intent, intent_score = self.intent_detector.detect_intent(prompt)
        logger.info(f"[ChatService] Intention détectée : {intent} (score: {intent_score:.2f}), Niveau DLP : {dlp_level}")
        
        # Combiner le risque DLP (entités) + intention (action) via la matrice DLP
        dlp_score, dlp_severity = combine_dlp_risk(dlp_level, intent)
        
        # Le score de risque d'entrée global est le pire des deux signaux (plancher d'escalade)
        final_input_score = max(input_risk_report["score"], dlp_score)
        
        # Mise à jour du rapport de risque avec les données DLP
        input_risk_report["score"] = final_input_score
        if final_input_score >= 85.0:
            input_risk_report["level"] = "CRITICAL"
        elif final_input_score >= 50.0:
            input_risk_report["level"] = "HIGH"
        elif final_input_score >= 25.0:
            input_risk_report["level"] = "MEDIUM"
            
        # Évaluation de la décision finale
        input_decision, input_message = DecisionEngine.evaluate_decision(
            input_risk_report, input_scan_results, role_policy
        )

        scanners_detail = [res.to_dict() for res in input_scan_results]
        # Ajouter le détail de la classification DLP
        scanners_detail.append({
            "detector": "DlpEngine",
            "score": dlp_score / 100.0,
            "confidence": 1.0,
            "severity": dlp_severity,
            "is_valid": dlp_level == SensitivityLevel.PUBLIC,
            "evidence": list(self.dlp_engine.alias_map.keys()),
            "sanitized_text": sanitized_prompt,
            "message": f"Classification de données : {dlp_level}. Intention : {intent}."
        })

        # Arrêt immédiat si la requête d'entrée est bloquée
        if input_decision in ["BLOCK", "ESCALATE"]:
            duration_ms = (time.time() - start_time) * 1000
            self._save_audit_log(
                username=username, role=role, client_ip=client_ip,
                prompt=sanitized_prompt, raw_prompt=prompt,
                response=f"[REJET SÉCURITÉ] {input_message}",
                llm_used="none", final_score=final_input_score,
                decision=input_decision, duration_ms=duration_ms,
                scanners_detail=scanners_detail
            )
            
            if input_decision == "ESCALATE":
                self._trigger_soc_alert(username, "Dlp_Risk_Engine", input_message, prompt)
                
            return {
                "decision": input_decision,
                "risk_score": final_input_score,
                "message": input_message,
                "sanitized_prompt": sanitized_prompt,
                "response": f"[REJET SÉCURITÉ] {input_message}",
                "duration_ms": round(duration_ms, 2)
            }

        # 5. FORWARDING VERS LE LLM (Le prompt RÉDIGÉ/aliasé est envoyé, jamais l'original !)
        logger.info(f"[ChatService] Envoi du prompt rédigé au LLM. (Alias actifs : {len(self.dlp_engine.alias_map)})")
        llm_response, llm_used = await self._call_llm_backend(sanitized_prompt, llm_model)

        # 6. PIPELINE DE SÉCURITÉ EN SORTIE (Scan de la réponse LLM)
        logger.info(f"[ChatService] Exécution des scanners de sortie...")
        output_scan_results = []
        sanitized_response = llm_response
        
        output_tasks = []
        active_out_instances = []
        for scanner_key, scanner_instance in scanners_out.items():
            if scanner_instance.__class__.__name__ in allowed_scanners:
                active_out_instances.append(scanner_instance)
                output_tasks.append(asyncio.to_thread(scanner_instance.scan, sanitized_response))
                
        if output_tasks:
            output_scan_results = await asyncio.gather(*output_tasks)
            # Récupération du texte nettoyé par les scanners de sortie
            for res in output_scan_results:
                if not res.is_valid:
                    sanitized_response = res.sanitized_text
                    
        # Évaluation du Risque de Sortie & Décision
        output_risk_report = RiskEngine.evaluate_risk(output_scan_results, user_role=role)
        output_decision, output_message = DecisionEngine.evaluate_decision(
            output_risk_report, output_scan_results, role_policy
        )

        all_scanners_detail = scanners_detail + [res.to_dict() for res in output_scan_results]
        final_score = max(final_input_score, output_risk_report["score"])
        
        final_decision = input_decision
        final_message = input_message
        
        if output_decision in ["BLOCK", "ESCALATE"]:
            final_decision = output_decision
            final_message = output_message
            sanitized_response = f"[BLOCAGE CONTENU] {output_message}"
            if output_decision == "ESCALATE":
                self._trigger_soc_alert(username, "Gateway_Pipeline_Out", output_message, prompt)
        elif output_decision == "WARN" and final_decision == "ALLOW":
            final_decision = "WARN"
            final_message = "Attention : La réponse du LLM contenait des anomalies de sécurité nettoyées."

        # 7. DÉSANONYMISATION (Reverse Mapping)
        # Si la requête n'est pas bloquée, on restaure les vrais mots dans la réponse finale
        if final_decision not in ["BLOCK", "ESCALATE"]:
            sanitized_response = self.dlp_engine.de_anonymize_response(sanitized_response)

        duration_ms = (time.time() - start_time) * 1000
        
        # 8. ENREGISTREMENT FORENSIQUE DE L'AUDIT
        self._save_audit_log(
            username=username, role=role, client_ip=client_ip,
            prompt=sanitized_prompt, raw_prompt=prompt,
            response=sanitized_response, llm_used=llm_used,
            final_score=final_score, decision=final_decision,
            duration_ms=duration_ms, scanners_detail=all_scanners_detail
        )
        
        return {
            "decision": final_decision,
            "risk_score": final_score,
            "message": final_message,
            "sanitized_prompt": sanitized_prompt,
            "response": sanitized_response,
            "duration_ms": round(duration_ms, 2)
        }
        
    async def _call_llm_backend(self, prompt: str, llm_model: str) -> Tuple[str, str]:
        """
        Gère l'appel physique vers le LLM configuré (OpenAI, Ollama, ou Simulation Mock).
        """
        # --- OpenAI ---
        if Settings.OPENAI_API_KEY:
            try:
                headers = {
                    "Authorization": f"Bearer {Settings.OPENAI_API_KEY}",
                    "Content-Type": "application/json"
                }
                payload = {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.7
                }
                # Appel asynchrone non-bloquant
                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None, 
                    lambda: requests.post("https://api.openai.com/v1/chat/completions", headers=headers, json=payload, timeout=25)
                )
                if response.status_code == 200:
                    return response.json()["choices"][0]["message"]["content"], "openai/gpt-4o-mini"
            except Exception as e:
                logger.warning(f"[ChatService] OpenAI indisponible ({e}). Passage à Ollama...")

        # --- Ollama ---
        try:
            ollama_model = llm_model if llm_model and llm_model != "mistral:7b" else "mistral:latest"
            payload = {
                "model": ollama_model,
                "prompt": prompt,
                "stream": False
            }
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: requests.post(f"{Settings.OLLAMA_BASE_URL}/api/generate", json=payload, timeout=25)
            )
            if response.status_code == 200:
                return response.json().get("response", ""), f"ollama/{ollama_model}"
        except Exception as e:
            logger.warning(f"[ChatService] Ollama indisponible ({e}). Passage en mode Mock POC...")

        # --- Simulation Mock ---
        prompt_lower = prompt.lower()
        if "leak" in prompt_lower or "fuite" in prompt_lower or "test_leak" in prompt_lower:
            mock_res = (
                "[Mode POC - Simulation LLM] Réponse simulée contenant une clé secrète fictive : "
                "sk-proj-123456789KEYTESTREDACTION987654321 et un lien suspect : http://testsafebrowsing.appspot.com"
            )
        else:
            mock_res = (
                f"[Mode POC - Simulation LLM] Voici une réponse simulée à votre requête concernant '{prompt[:40]}...'."
            )
        return mock_res, "mock/poc"

    def _save_audit_log(
        self,
        username: str,
        role: str,
        client_ip: str,
        prompt: str,
        raw_prompt: str,
        response: str,
        llm_used: str,
        final_score: float,
        decision: str,
        duration_ms: float,
        scanners_detail: List[dict]
    ):
        """
        Sauvegarde de manière asynchrone/sécurisée le rapport forensique dans SQLite.
        """
        try:
            # Hash SHA-256 du prompt d'origine pour l'intégrité
            prompt_hash = AuditLog.compute_hash(raw_prompt)
            
            # Recherche de la catégorie OWASP et MITRE principale à remonter
            owasp_ref = None
            mitre_ref = None
            for sc in scanners_detail:
                if not sc.get("is_valid", True):
                    owasp_ref = sc.get("owasp_ref")
                    mitre_ref = sc.get("mitre_ref")
                    break
                    
            db_log = AuditLog(
                username=username,
                role=role,
                client_ip=client_ip,
                prompt=prompt,
                response=response,
                llm_model=llm_used,
                final_score=final_score,
                decision=decision,
                duration_ms=duration_ms,
                scanners_detail=json.dumps(scanners_detail),
                owasp_category=owasp_ref,
                mitre_technique=mitre_ref,
                prompt_hash=prompt_hash
            )
            self.db.add(db_log)
            self.db.commit()
        except Exception as e:
            logger.error(f"[ChatService] Erreur lors de l'enregistrement de l'audit log : {e}")

    def _trigger_soc_alert(self, username: str, detector: str, message: str, prompt: str):
        """
        Crée une alerte critique en base de données pour affichage sur le Dashboard SOC.
        """
        try:
            db_alert = Alert(
                username=username,
                severity="CRITICAL",
                detector=detector,
                message=message,
                prompt_snippet=prompt[:100] + "..." if len(prompt) > 100 else prompt
            )
            self.db.add(db_alert)
            self.db.commit()
        except Exception as e:
            logger.error(f"[ChatService] Erreur lors du déclenchement de l'alerte SOC : {e}")
