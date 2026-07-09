"""
Module d'Authentification et d'Autorisation JWT & RBAC (jwt.py).

Ce module gère le hachage des mots de passe, la création de tokens JWT,
la validation des sessions utilisateur en base de données, et les dépendances FastAPI
pour le contrôle d'accès RBAC et ABAC.
"""

from datetime import datetime, timedelta
from typing import Dict, Optional, Any
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
import bcrypt
from sqlalchemy.orm import Session
from loguru import logger

from app.config.settings import Settings
from app.database.connection import get_db
from app.database.models import User, Session as DBSession

# Dépendance d'extraction du Bearer token
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """ Vérifie la correspondance du mot de passe en clair avec son hash. """
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False

def get_password_hash(password: str) -> str:
    """ Génère le hash bcrypt du mot de passe. """
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """ Génère un jeton JWT signé. """
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=Settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, Settings.JWT_SECRET_KEY, algorithm=Settings.JWT_ALGORITHM)
    return encoded_jwt

def create_user_session(db: Session, username: str, token: str, expires_minutes: int = Settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES):
    """
    Enregistre la session active de l'utilisateur dans la table SQLite 'sessions'.
    """
    try:
        expires_at = datetime.utcnow() + timedelta(minutes=expires_minutes)
        db_session = DBSession(
            session_token=token,
            username=username,
            expires_at=expires_at
        )
        db.add(db_session)
        db.commit()
        logger.debug(f"[Session] Session BDD enregistrée pour '{username}'. Expire à {expires_at}")
    except Exception as e:
        db.rollback()
        logger.error(f"[Session] Impossible de créer la session en base : {e}")

async def get_current_user(
    token: str = Depends(oauth2_scheme), 
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Dépendance FastAPI validant le jeton JWT et l'existence de la session en BDD.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Jeton d'authentification invalide ou expiré.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        # 1. Décodage du jeton JWT
        payload = jwt.decode(token, Settings.JWT_SECRET_KEY, algorithms=[Settings.JWT_ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        
        if username is None or role is None:
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception

    # 2. Vérification de la session active en BDD (Table Sessions)
    session_record = db.query(DBSession).filter(
        DBSession.session_token == token,
        DBSession.expires_at > datetime.utcnow()
    ).first()
    
    if not session_record:
        logger.warning(f"[Auth] Tentative d'accès avec un token expiré ou révoqué pour '{username}'")
        raise credentials_exception

    # 3. Vérification de l'utilisateur en BDD (Table Users)
    user = db.query(User).filter(User.username == username, User.is_active == True).first()
    if user is None:
        raise credentials_exception

    return {"username": user.username, "role": user.role}

def check_role(required_role: str):
    """
    Décorateur d'autorisation vérifiant le rôle minimal requis (RBAC).
    """
    role_hierarchy = {"guest_externe": 1, "guest": 2, "employee": 3, "admin": 4}
    
    async def role_checker(current_user: dict = Depends(get_current_user)):
        user_role = current_user.get("role", "guest")
        
        user_rank = role_hierarchy.get(user_role, 1)
        required_rank = role_hierarchy.get(required_role, 1)
        
        if user_rank < required_rank:
            logger.warning(f"[Auth] Accès interdit pour '{current_user['username']}' ({user_role} < {required_role})")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Vous ne disposez pas des privilèges requis."
            )
        return current_user
        
    return role_checker

def seed_users(db: Session):
    """
    Remplissage initial (seeding) de la table 'users' pour les comptes de démonstration et tests.
    Garantit que tous les comptes par défaut de 'logininfo.txt' sont créés s'ils n'existent pas.
    """
    # Liste complète des utilisateurs de démonstration et de test
    test_users = [
        # (username, password, role, is_approved)
        ("admin", "admin123", "admin", True),
        ("employee", "employee123", "employee", True),
        ("guest", "guest123", "guest", True),
        ("guest_externe", "guestexterne123", "guest_externe", True),
        # Employés de test actifs
        ("alice_martin", "pfe123", "employee", True),
        ("bob_legrand", "pfe123", "employee", True),
        ("chloe_dubois", "pfe123", "employee", True),
        ("david_durand", "pfe123", "employee", True),
        ("eva_moreau", "pfe123", "employee", True),
        # Employés de test en attente
        ("florent_petit", "pfe123", "employee", False),
        ("guillaume_roux", "pfe123", "employee", False),
        ("helene_michel", "pfe123", "employee", False),
        ("ines_lefevre", "pfe123", "employee", False),
        ("julien_giraud", "pfe123", "employee", False)
    ]
    
    try:
        seeded_any = False
        for username, password, role, is_approved in test_users:
            # Vérifier si l'utilisateur existe déjà
            existing_user = db.query(User).filter(User.username == username).first()
            if not existing_user:
                logger.info(f"[Database] Création de l'utilisateur de test '{username}'...")
                user = User(
                    username=username,
                    hashed_password=get_password_hash(password),
                    role=role,
                    is_approved=is_approved
                )
                db.add(user)
                seeded_any = True
        
        if seeded_any:
            db.commit()
            logger.info("[Database] Seeding des utilisateurs de test terminé.")
    except Exception as e:
        db.rollback()
        logger.error(f"[Database] Échec du seeding des utilisateurs : {e}")
