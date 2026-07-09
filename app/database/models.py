"""
Modèles ORM de la Base de Données (models.py).

Ce module définit les schémas des tables SQLite gérées par SQLAlchemy.
Conforme aux exigences du PFE Master SSI, il implémente les 5 tables d'audit, de sécurité et d'accès :
- User : Utilisateurs et rôles (RBAC).
- AuditLog : Historique forensique des scans et réponses LLM (OWASP LLM10).
- Policy : Enregistrement des règles applicatives actives en BDD.
- Alert : Journal des alertes critiques remontées au SOC (Escalades).
- Session : Session utilisateur en cours de validité.
"""

from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from app.database.connection import Base
import hashlib

class User(Base):
    """
    Table stockant les utilisateurs et leurs rôles pour le contrôle d'accès RBAC.
    """
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(50), default="guest", nullable=False)  # admin, employee, guest, guest_externe
    is_active = Column(Boolean, default=True, nullable=False)
    is_approved = Column(Boolean, default=True, nullable=False)  # Approbation par l'admin
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relations
    sessions = relationship("Session", back_populates="user", cascade="all, delete")
    alerts = relationship("Alert", back_populates="user")

    def __repr__(self):
        return f"<User username={self.username} role={self.role} approved={self.is_approved}>"


class AuditLog(Base):
    """
    Table stockant toutes les transactions de la Gateway (Input & Output).
    Répond directement à l'exigence OWASP LLM10 (Insufficient Monitoring and Logging).
    """
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    # Données utilisateur
    username = Column(String(100), nullable=False, index=True)
    role = Column(String(50), nullable=False)
    client_ip = Column(String(45), nullable=True)  # Supporte IPv4 et IPv6
    
    # Contenus et contextes
    prompt = Column(Text, nullable=False)
    response = Column(Text, nullable=True)
    llm_model = Column(String(100), nullable=True)  # Nom du LLM sollicité (ex: mistral:7b)
    
    # Décisions de sécurité
    final_score = Column(Float, nullable=False)  # Score unifié (0-100) du RiskEngine
    decision = Column(String(50), nullable=False, index=True)  # ALLOW / WARN / BLOCK / ESCALATE
    duration_ms = Column(Float, nullable=False)  # Temps d'exécution total
    
    # Détail structuré JSON de tous les scanners activés
    scanners_detail = Column(Text, nullable=False)

    # Enrichissement OWASP LLM Top 10 + MITRE ATLAS
    owasp_category  = Column(String(100), nullable=True)   # ex: "LLM01 - Prompt Injection"
    mitre_technique = Column(String(150), nullable=True)   # ex: "AML.T0054 - LLM Prompt Injection"
    prompt_hash     = Column(String(64),  nullable=True)   # SHA-256 du prompt original (forensique)

    @staticmethod
    def compute_hash(text: str) -> str:
        """Calcule le SHA-256 d'un prompt pour la traçabilité forensique."""
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def __repr__(self):
        return f"<AuditLog id={self.id} user={self.username} decision={self.decision}>"


class Policy(Base):
    """
    Table stockant une réplique ou surcharge des politiques de sécurité.
    Permet l'audit des modifications de politiques (gouvernance réglementaire).
    """
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, index=True)
    role = Column(String(50), unique=True, index=True, nullable=False)
    max_allowed_risk = Column(Float, nullable=False)
    rate_limit = Column(String(50), nullable=False)
    allowed_llms_json = Column(Text, nullable=False)  # Liste sérialisée en JSON
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<Policy role={self.role} max_risk={self.max_allowed_risk}>"


class Alert(Base):
    """
    Table d'escalade stockant les alertes de sécurité hautement critiques détectées (ESCALATE).
    Conforme aux principes d'alerte de niveau SOC du MITRE ATLAS framework.
    """
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    username = Column(String(100), ForeignKey("users.username"), nullable=False)
    severity = Column(String(50), default="CRITICAL", nullable=False)  # HIGH / CRITICAL
    detector = Column(String(100), nullable=False)  # Le scanner à l'origine (ex: PromptInjectionScanner)
    message = Column(Text, nullable=False)
    prompt_snippet = Column(String(255), nullable=True)  # Extrait du prompt suspect
    is_resolved = Column(Boolean, default=False, nullable=False)
    resolved_by = Column(String(100), nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    # Relations
    user = relationship("User", back_populates="alerts")

    def __repr__(self):
        return f"<Alert id={self.id} detector={self.detector} severity={self.severity}>"


class Session(Base):
    """
    Table de suivi des sessions de connexions actives.
    Permet de révoquer des accès JWT en cas de compromission (sécurité proactive).
    """
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_token = Column(String(255), unique=True, index=True, nullable=False)
    username = Column(String(100), ForeignKey("users.username"), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relations
    user = relationship("User", back_populates="sessions")

    def __repr__(self):
        return f"<Session user={self.username} expires={self.expires_at}>"


class Todo(Base):
    """
    Table stockant les tâches Todo des employés (utilitaire de productivité).
    """
    __tablename__ = "todos"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    task = Column(String(255), nullable=False)
    completed = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<Todo id={self.id} task={self.task} completed={self.completed}>"
