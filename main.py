"""
Point d'Entrée Principal de la Secure AI Gateway (main.py).

Ce module initialise FastAPI, configure la base de données, gère l'authentification JWT,
implémente le rate limiting dynamique, et orchestre le double pipeline de scan (Input/Output).
Il gère également la communication avec le LLM (Ollama ou OpenAI) et redirige vers le tableau de bord SOC.
Fait référence à l'OWASP LLM Top 10 (LLM01, LLM02, LLM06, LLM10) et au MITRE ATLAS framework.
"""

import time
import requests
from typing import Dict, Any, List
from fastapi import FastAPI, Depends, HTTPException, status, Form
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from loguru import logger

from config import OLLAMA_BASE_URL, OLLAMA_MODEL, OPENAI_API_KEY
from database import init_db, get_db, log_event
from auth import create_access_token, get_current_user, USER_DATABASE, verify_password
from policy_engine import PolicyEngine
from risk_engine import RiskEngine
from decision_engine import DecisionEngine

# Importation des Scanners d'Entrée
from scanners.input.prompt_injection import PromptInjectionScanner
from scanners.input.secrets import SecretsScanner
from scanners.input.pii import PIIScanner
from scanners.input.keywords import KeywordsScanner
from scanners.input.toxicity import ToxicityScanner

# Importation des Scanners de Sortie
from scanners.output.secrets_leakage import SecretsLeakageScanner
from scanners.output.malicious_urls import MaliciousURLsScanner
from scanners.output.toxicity import OutputToxicityScanner

app = FastAPI(
    title="Secure AI Gateway",
    description="POC de plateforme de gouvernance et de sécurisation des interactions avec l'IA générative",
    version="1.0.0"
)

# Initialisation de la base de données SQLite
init_db()

# Initialisation des moteurs de politique
policy_engine = PolicyEngine()

# =====================================================================
# Initialisation des instances de Scanners (Singletons à l'échelle de l'app)
# =====================================================================
scanners_in = {
    "prompt_injection": PromptInjectionScanner(threshold=0.5),
    "secrets": SecretsScanner(threshold=0.5),
    "pii": PIIScanner(threshold=0.5),
    "keywords": KeywordsScanner(similarity_threshold=0.75),
    "toxicity": ToxicityScanner(threshold=0.5)
}

scanners_out = {
    "secrets_leakage": SecretsLeakageScanner(threshold=0.5),
    "malicious_urls": MaliciousURLsScanner(),
    "toxicity": OutputToxicityScanner(threshold=0.5)
}

# =====================================================================
# Gestion du Rate Limiting en Mémoire (Basé sur le rôle utilisateur)
# =====================================================================
REQUEST_HISTORY: Dict[str, List[float]] = {}

def apply_rate_limit(username: str, rate_limit_str: str):
    """
    Applique un rate limiting dynamique basé sur l'historique des requêtes en mémoire.
    Format attendu du rate_limit_str : 'X/minute' ou 'X/hour'
    """
    try:
        parts = rate_limit_str.split("/")
        limit = int(parts[0])
        period = parts[1].lower()
    except Exception:
        limit = 30
        period = "minute"
        
    now = time.time()
    window = 60 if "minute" in period else 3600

    # Initialisation de l'historique pour l'utilisateur
    if username not in REQUEST_HISTORY:
        REQUEST_HISTORY[username] = []

    # Nettoyage des anciennes requêtes hors de la fenêtre
    REQUEST_HISTORY[username] = [t for t in REQUEST_HISTORY[username] if now - t < window]

    if len(REQUEST_HISTORY[username]) >= limit:
        logger.warning(f"Rate limit dépassé pour l'utilisateur '{username}' ({len(REQUEST_HISTORY[username])} requêtes dans la fenêtre).")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Débit maximal dépassé. Limite autorisée : {rate_limit_str}."
        )

    REQUEST_HISTORY[username].append(now)

# =====================================================================
# Routage & API Endpoints
# =====================================================================

@app.get("/", include_in_schema=False)
def index_redirect():
    """ Redirige l'accès à la racine vers la page du dashboard SOC. """
    return RedirectResponse(url="/dashboard")

@app.post("/token", summary="Génération du token JWT d'authentification")
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    """
    Point d'accès standard OAuth2 pour obtenir un jeton JWT.
    """
    user = USER_DATABASE.get(form_data.username)
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Identifiants incorrects.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Intégration du rôle de l'utilisateur dans le token pour le RBAC
    access_token = create_access_token(
        data={"sub": user["username"], "role": user["role"]}
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/gateway/query", summary="Passerelle sécurisée de requête LLM (Secure Gateway)")
def secure_gateway_query(
    prompt: str = Form(...),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Point d'accès principal de la Secure AI Gateway.
    Analyse le prompt utilisateur (Entrée), exécute la requête LLM, et analyse la réponse (Sortie).
    Toutes les traces d'audits et décisions sont sauvegardées.
    """
    start_time = time.time()
    username = current_user["username"]
    role = current_user["role"]

    # 1. Récupération des politiques d'accès pour le rôle
    role_policy = policy_engine.get_policy_for_role(role)
    rate_limit_str = role_policy.get("rate_limit", "30/minute")
    
    # 2. Application du Rate Limiting dynamique
    apply_rate_limit(username, rate_limit_str)

    logger.info(f"Début de traitement de requête pour l'utilisateur '{username}' (Rôle: {role})")
    
    input_scan_results: List[Any] = []
    sanitized_prompt = prompt
    allowed_scanners = role_policy.get("allowed_scanners", [])

    # 3. PIPELINE DE SCANNERS D'ENTRÉE (Input Scanner Pipeline)
    # Exécution séquentielle des scanners d'entrée autorisés par la politique
    for scanner_key, scanner_instance in scanners_in.items():
        # Trouver la classe du scanner correspondante
        scanner_class_name = scanner_instance.__class__.__name__
        if scanner_class_name in allowed_scanners:
            logger.debug(f"Exécution du scanner d'entrée : {scanner_class_name}")
            # On passe sanitized_prompt pour accumuler les nettoyages successifs (PII et secrets)
            res = scanner_instance.scan(sanitized_prompt)
            input_scan_results.append(res)
            sanitized_prompt = res.sanitized_text

    # 4. Calcul du score de risque global d'entrée & Décision
    input_risk_score = RiskEngine.calculate_risk_score(input_scan_results)
    input_decision, input_message = DecisionEngine.evaluate_decision(
        input_risk_score, input_scan_results, role_policy
    )

    # Convertir les ScanResults en dictionnaires pour l'enregistrement JSON
    scanners_detail = [res.to_dict() for res in input_scan_results]

    # Si la décision d'entrée est BLOCK ou ESCALATE, on arrête immédiatement
    if input_decision in ["BLOCK", "ESCALATE"]:
        duration_ms = (time.time() - start_time) * 1000
        log_event(
            db=db,
            username=username,
            role=role,
            prompt=prompt,
            response=f"[REJET SÉCURITÉ] {input_message}",
            final_score=input_risk_score,
            decision=input_decision,
            duration_ms=duration_ms,
            scanners_detail=scanners_detail
        )
        return {
            "decision": input_decision,
            "risk_score": input_risk_score,
            "message": input_message,
            "sanitized_prompt": sanitized_prompt,
            "response": None,
            "duration_ms": round(duration_ms, 2)
        }

    # 5. EXECUTION DU LLM (FORWARDING TO LLM ENGINE)
    # Si la requête passe l'entrée, nous envoyons le prompt nettoyé au LLM
    llm_response = ""
    try:
        # Tentative d'appel à Ollama local (Mistral 7B)
        logger.info(f"Envoi du prompt nettoyé au LLM local (Ollama - Modèle: {OLLAMA_MODEL})")
        payload = {
            "model": OLLAMA_MODEL,
            "prompt": sanitized_prompt,
            "stream": False
        }
        # Timeout de 30 secondes pour l'inférence locale
        response = requests.post(f"{OLLAMA_BASE_URL}/api/generate", json=payload, timeout=30)
        
        if response.status_code == 200:
            llm_response = response.json().get("response", "")
        else:
            raise requests.exceptions.RequestException(f"Code statut HTTP anormal : {response.status_code}")
            
    except Exception as e:
        logger.warning(f"Ollama local indisponible ou en erreur : {e}. Utilisation d'une réponse simulée pour le POC.")
        # Génération d'une réponse de démonstration robuste pour que le POC soit toujours fonctionnel
        llm_response = (
            f"[Mode POC - Simulation LLM] Voici une réponse factice générée en réponse à votre prompt : "
            f"'{sanitized_prompt}'. Pour tester les scanners de sortie, voici une clé API OpenAI simulée : "
            f"sk-proj-POC123456789KEYTESTREDACTION987654321 et un lien test : http://testsafebrowsing.appspot.com"
        )

    # 6. PIPELINE DE SCANNERS DE SORTIE (Output Scanner Pipeline)
    output_scan_results: List[Any] = []
    sanitized_response = llm_response

    for scanner_key, scanner_instance in scanners_out.items():
        scanner_class_name = scanner_instance.__class__.__name__
        if scanner_class_name in allowed_scanners:
            logger.debug(f"Exécution du scanner de sortie : {scanner_class_name}")
            res = scanner_instance.scan(sanitized_response)
            output_scan_results.append(res)
            sanitized_response = res.sanitized_text

    # 7. Calcul du score de risque global de sortie & Décision finale
    output_risk_score = RiskEngine.calculate_risk_score(output_scan_results)
    output_decision, output_message = DecisionEngine.evaluate_decision(
        output_risk_score, output_scan_results, role_policy
    )

    # Fusionner tous les détails des scanners pour l'audit SQL
    all_scanners_detail = scanners_detail + [res.to_dict() for res in output_scan_results]
    
    # Décision finale consolidée (si la sortie est bloquée, la décision globale devient BLOCK)
    final_decision = input_decision
    final_message = input_message
    
    if output_decision in ["BLOCK", "ESCALATE"]:
        final_decision = output_decision
        final_message = output_message
        sanitized_response = f"[BLOCAGE CONTENU] {output_message}"
    elif output_decision == "WARN" and final_decision == "ALLOW":
        final_decision = "WARN"
        final_message = output_message

    duration_ms = (time.time() - start_time) * 1000

    # 8. Enregistrement de l'événement complet d'audit de sécurité
    log_event(
        db=db,
        username=username,
        role=role,
        prompt=prompt,
        response=sanitized_response,
        final_score=max(input_risk_score, output_risk_score),
        decision=final_decision,
        duration_ms=duration_ms,
        scanners_detail=all_scanners_detail
    )

    return {
        "decision": final_decision,
        "risk_score": max(input_risk_score, output_risk_score),
        "message": final_message,
        "sanitized_prompt": sanitized_prompt,
        "response": sanitized_response,
        "duration_ms": round(duration_ms, 2)
    }

# Inclusion des fichiers de routes secondaires (Dashboard SOC)
# L'importation se fait ici pour éviter les imports circulaires
from dashboard.router import router as dashboard_router
app.include_router(dashboard_router)
