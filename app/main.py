"""
Point d'Entrée Principal de la Secure AI Gateway (main.py).

Ce module initialise l'application FastAPI, configure les connexions à la base de données
et le seeding des comptes utilisateurs, applique les middlewares de durcissement HTTP,
et orchestre le double pipeline de scan (Input/Output) avec évaluation dynamique des risques (ABAC/RBAC).
Fait référence à l'OWASP LLM Top 10 (LLM01, LLM02, LLM06, LLM10) et au MITRE ATLAS framework.
"""

import time
import requests
import os
from typing import Dict, Any, List
from fastapi import FastAPI, Depends, HTTPException, status, Form
from fastapi.staticfiles import StaticFiles
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from loguru import logger

from app.config.settings import Settings
from app.database.connection import init_db, get_db, SessionLocal
from app.database.models import AuditLog, Alert
from app.auth.jwt import (
    create_access_token, get_current_user, verify_password, 
    seed_users, create_user_session
)
from app.core.security import SecurityHeadersMiddleware, setup_cors, sanitize_input
from app.schemas.validation import QueryRequest, QueryResponse, TokenResponse, ChatResponse
from app.engines.policy import PolicyEngine
from app.engines.risk import RiskEngine
from app.engines.decision import DecisionEngine
from app.services.chat_service import ChatService

# Importation des Scanners d'Entrée
from app.scanners.input.prompt_injection import PromptInjectionScanner
from app.scanners.input.secrets import SecretsScanner
from app.scanners.input.pii import PIIScanner
from app.scanners.input.keywords import KeywordsScanner
from app.scanners.input.toxicity import ToxicityScanner

# Importation des Scanners de Sortie
from app.scanners.output.secrets_leakage import SecretsLeakageScanner
from app.scanners.output.malicious_urls import MaliciousURLsScanner
from app.scanners.output.toxicity import OutputToxicityScanner

app = FastAPI(
    title="Secure AI Gateway",
    description="POC de plateforme de gouvernance et de sécurisation des interactions avec l'IA générative",
    version="1.0.0"
)

# 1. Configuration des Middlewares de Sécurité (CORS, En-têtes HTTP)
setup_cors(app)
app.add_middleware(SecurityHeadersMiddleware)

# Montage du dossier static pour servir Chart.js en mode local/hors-ligne
static_dir = os.path.join(os.path.dirname(__file__), "dashboard", "static")
app.mount("/static", StaticFiles(directory=static_dir), name="static")

# 2. Initialisation de la Base de Données & Seeding utilisateur
init_db()
db_session = SessionLocal()
try:
    seed_users(db_session)
finally:
    db_session.close()

# 3. Initialisation du Policy Engine
policy_engine = PolicyEngine()

# =====================================================================
# Initialisation des instances de Scanners (Singletons à l'échelle de l'app)
# =====================================================================
scanners_in = {
    "secrets": SecretsScanner(threshold=0.5),
    "pii": PIIScanner(threshold=0.7),
    "prompt_injection": PromptInjectionScanner(threshold=0.5),
    "keywords": KeywordsScanner(similarity_threshold=0.75),
    "toxicity": ToxicityScanner(threshold=0.5)
}

scanners_out = {
    "secrets_leakage": SecretsLeakageScanner(threshold=0.5),
    "malicious_urls": MaliciousURLsScanner(),
    "toxicity": OutputToxicityScanner(threshold=0.5)
}

# =====================================================================
# Rate Limiting dynamique
# =====================================================================
REQUEST_HISTORY: Dict[str, List[float]] = {}

def apply_rate_limit(username: str, rate_limit_str: str):
    """
    Applique le rate limiting dynamique configuré par rôle.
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

    if username not in REQUEST_HISTORY:
        REQUEST_HISTORY[username] = []

    REQUEST_HISTORY[username] = [t for t in REQUEST_HISTORY[username] if now - t < window]

    if len(REQUEST_HISTORY[username]) >= limit:
        logger.warning(f"[RateLimit] Débit bloqué pour '{username}' ({len(REQUEST_HISTORY[username])} req/window).")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Débit maximal dépassé. Limite autorisée : {rate_limit_str}."
        )

    REQUEST_HISTORY[username].append(now)

# =====================================================================
# API Endpoints
# =====================================================================

@app.get("/", include_in_schema=False)
def index_redirect():
    """ Redirige les requêtes de la racine vers la page de connexion. """
    return RedirectResponse(url="/login")

@app.post("/token", response_model=TokenResponse, summary="Génération du token JWT")
def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    """
    Vérifie les identifiants et génère un jeton JWT. Enregistre la session active.
    """
    from app.database.models import User as DBUser
    user = db.query(DBUser).filter(DBUser.username == form_data.username, DBUser.is_active == True).first()
    
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Identifiants incorrects.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_approved:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Votre compte est en attente d'approbation par l'administrateur.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    token = create_access_token(
        data={"sub": user.username, "role": user.role}
    )
    
    # Enregistrement de la session dans la BDD pour audit et révocations
    create_user_session(db, user.username, token)
    
    return {"access_token": token, "token_type": "bearer"}

@app.post("/register", summary="Inscription d'un nouvel employé")
def register_new_user(
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    """
    Inscrit un nouvel employé en base de données. Par défaut, son compte est inactif
    et en attente d'approbation (is_approved = False).
    """
    from app.database.models import User as DBUser
    from app.auth.jwt import get_password_hash
    
    existing = db.query(DBUser).filter(DBUser.username == username).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Nom d'utilisateur déjà pris."
        )
        
    new_user = DBUser(
        username=username,
        hashed_password=get_password_hash(password),
        role="employee",      # Rôle par défaut
        is_approved=False     # En attente d'approbation par l'admin !
    )
    try:
        db.add(new_user)
        db.commit()
        return {"message": "Compte créé avec succès. En attente d'approbation par l'administrateur."}
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erreur lors de la création du compte : {e}"
        )

@app.post("/gateway/query", response_model=QueryResponse, summary="Passerelle sécurisée de requêtes LLM")
async def secure_gateway_query(
    prompt: str = Form(...),
    llm_model: str = Form("mistral:7b"),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Point d'accès de la Gateway sécurisant le prompt en entrée, interrogeant le LLM,
    puis validant la réponse en sortie (orchestration isolée via ChatService).
    """
    username = current_user["username"]
    role = current_user["role"]

    # 1. Récupération des politiques applicables au rôle
    role_policy = policy_engine.get_policy_for_role(role)

    # 2. Application du Rate Limiting
    apply_rate_limit(username, role_policy.get("rate_limit", "30/minute"))

    # 3. Validation des attributs (ABAC) : longueur du prompt et modèle LLM
    is_attr_valid, attr_error = policy_engine.validate_attributes(prompt, llm_model, role_policy)
    if not is_attr_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=attr_error
        )

    # 4. Assainissement basique du prompt (anti-XSS et caractères invalides)
    sanitized_prompt = sanitize_input(prompt)
    
    # 5. Appel de l'orchestrateur de service
    service = ChatService(db)
    result = await service.process_query(
        prompt=sanitized_prompt,
        username=username,
        role=role,
        llm_model=llm_model,
        role_policy=role_policy,
        scanners_in=scanners_in,
        scanners_out=scanners_out
    )
    
    return result

import uuid

@app.post("/gateway/chat", response_model=ChatResponse, summary="Interface Chat client minimale (OWASP LLM06)")
async def secure_chat_client(
    prompt: str = Form(...),
    llm_model: str = Form("mistral:7b"),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Endpoint destiné au client de chat utilisateur final.
    Retourne une réponse minimale et sécurisée sans révéler de données internes (scanners, scores).
    """
    username = current_user["username"]
    role = current_user["role"]

    # 1. Récupération des politiques
    role_policy = policy_engine.get_policy_for_role(role)
    rate_limit_str = role_policy.get("rate_limit", "30/minute")
    
    # 2. Rate Limiting
    apply_rate_limit(username, rate_limit_str)

    # 3. Validation des attributs (ABAC)
    is_attr_valid, attr_error = policy_engine.validate_attributes(prompt, llm_model, role_policy)
    if not is_attr_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=attr_error
        )

    # 4. Assainissement
    sanitized_prompt = sanitize_input(prompt)
    
    # 5. Exécution du pipeline
    service = ChatService(db)
    result = await service.process_query(
        prompt=sanitized_prompt,
        username=username,
        role=role,
        llm_model=llm_model,
        role_policy=role_policy,
        scanners_in=scanners_in,
        scanners_out=scanners_out
    )
    
    request_id = str(uuid.uuid4())
    decision = result["decision"]
    
    # Cartographie vers les statuts minimaux exigés par la posture ChatGPT Enterprise
    if decision in ["BLOCK", "ESCALATE"]:
        status_str = "refused"
        msg_str = f"Votre requête a été rejetée par la passerelle de sécurité (Réf: {request_id})."
        resp_val = None
    elif decision == "WARN":
        status_str = "protected"
        msg_str = "Avertissement de sécurité : Données sensibles détectées et épurées."
        resp_val = result["response"]
    else:
        status_str = "answered"
        msg_str = "Traitement réussi."
        resp_val = result["response"]
        
    return ChatResponse(
        request_id=request_id,
        status=status_str,
        message=msg_str,
        response=resp_val
    )

# Inclusion du routeur pour l'interface d'administration SOC
from app.dashboard.router import router as dashboard_router
app.include_router(dashboard_router)


