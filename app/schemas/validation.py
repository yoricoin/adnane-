"""
Schémas de Validation de Données (validation.py).

Ce module définit les schémas de données Pydantic (BaseModel) utilisés pour la validation
des flux d'entrée et de sortie de la passerelle. Cela prévient les injections de type "payload"
et garantit un contrat de format strict de type API REST.
"""

from typing import List, Optional, Any
from datetime import datetime
from pydantic import BaseModel, Field, validator

class TokenResponse(BaseModel):
    """
    Schéma de réponse pour la génération de jeton JWT.
    """
    access_token: str = Field(..., description="Le jeton d'accès JWT")
    token_type: str = Field(default="bearer", description="Le type de jeton")

class UserCreate(BaseModel):
    """
    Schéma de création d'un utilisateur dans le système de la Gateway (RBAC).
    """
    username: str = Field(..., min_length=3, max_length=50, description="Nom de l'utilisateur")
    password: str = Field(..., min_length=6, description="Mot de passe en clair (min 6 caractères)")
    role: str = Field(default="guest", description="Rôle RBAC : admin, employee, guest, guest_externe")

    @validator("role")
    def validate_role(cls, v):
        valid_roles = ["admin", "employee", "guest", "guest_externe"]
        if v not in valid_roles:
            raise ValueError(f"Rôle invalide. Les rôles autorisés sont : {', '.join(valid_roles)}")
        return v

class UserResponse(BaseModel):
    """
    Schéma de retour d'informations utilisateur.
    """
    username: str
    role: str
    is_active: bool
    created_at: datetime

    class Config:
        orm_mode = True  # Pydantic v1 / config pour liaison SQLAlchemy ORM
        from_attributes = True  # Requis pour Pydantic v2

class QueryRequest(BaseModel):
    """
    Schéma de requête envoyé à la Gateway par l'utilisateur.
    """
    prompt: str = Field(..., min_length=1, max_length=15000, description="Le prompt brut de l'utilisateur")
    llm_model: Optional[str] = Field(default="mistral:7b", description="Nom du LLM cible (ex: mistral:7b)")

class QueryResponse(BaseModel):
    """
    Schéma de réponse renvoyé par la Gateway après filtrage.
    """
    decision: str = Field(..., description="La décision de sécurité : ALLOW, WARN, BLOCK, ESCALATE")
    risk_score: float = Field(..., description="Le score de risque global consolidé (0 à 100)")
    message: str = Field(..., description="Message explicatif de l'arbitrage")
    sanitized_prompt: str = Field(..., description="Le prompt nettoyé après scan d'entrée")
    response: Optional[str] = Field(default=None, description="La réponse du LLM (ou message de blocage/anonymisé)")
    duration_ms: float = Field(..., description="Durée totale de traitement en millisecondes")

class AuditLogResponse(BaseModel):
    """
    Schéma d'affichage d'un log d'audit.
    """
    id: int
    timestamp: datetime
    username: str
    role: str
    client_ip: Optional[str]
    prompt: str
    response: Optional[str]
    llm_model: Optional[str]
    final_score: float
    decision: str
    duration_ms: float
    scanners_detail: str

    class Config:
        from_attributes = True

class ChatResponse(BaseModel):
    """
    Schéma de réponse minimal destiné au client final pour préserver la confidentialité (OWASP LLM06).
    """
    request_id: str
    status: str  # answered, protected (WARN), refused (BLOCK/ESCALATE)
    message: str
    response: Optional[str] = None
