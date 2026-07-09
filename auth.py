"""
Module d'Authentification et d'Autorisation JWT (auth.py).

Ce module gère le hachage des mots de passe, la création et la validation des jetons JWT,
ainsi que la gestion du Contrôle d'Accès basé sur les Rôles (RBAC) conforme aux normes
de sécurité de l'industrie pour sécuriser la Secure AI Gateway.
"""

from datetime import datetime, timedelta
from typing import Dict, Optional, Any
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from loguru import logger

from config import JWT_SECRET_KEY, JWT_ALGORITHM, JWT_ACCESS_TOKEN_EXPIRE_MINUTES

# Initialisation du contexte de hachage de mots de passe avec bcrypt
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Dépendance de récupération du token OAuth2 depuis l'en-tête Authorization (Bearer Token)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")

# =====================================================================
# Base d'utilisateurs factice pour le POC de la Gateway
# =====================================================================
# En production, ces données seraient stockées de manière chiffrée dans une table SQL dédiée
USER_DATABASE = {
    "admin": {
        "username": "admin",
        # Hash bcrypt de "admin123"
        "hashed_password": pwd_context.hash("admin123"),
        "role": "admin"
    },
    "employee": {
        "username": "employee",
        # Hash bcrypt de "employee123"
        "hashed_password": pwd_context.hash("employee123"),
        "role": "employee"
    },
    "guest": {
        "username": "guest",
        # Hash bcrypt de "guest123"
        "hashed_password": pwd_context.hash("guest123"),
        "role": "guest"
    }
}

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Vérifie si le mot de passe en clair correspond au hash stocké.
    """
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    """
    Hache le mot de passe fourni avec l'algorithme bcrypt.
    """
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """
    Génère un jeton d'accès JWT signé.
    
    Args:
        data (dict): Données utiles (payload) à chiffrer dans le jeton.
        expires_delta (Optional[timedelta]): Durée avant expiration facultative.
        
    Returns:
        str: Le token JWT signé sous forme de chaîne de caractères.
    """
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    logger.debug(f"Jeton JWT créé pour l'utilisateur '{data.get('sub')}' expirant à {expire}")
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth2_scheme)) -> Dict[str, Any]:
    """
    Dépendance FastAPI validant le jeton JWT et extrayant l'identité de l'utilisateur.
    
    Args:
        token (str): Jeton extrait de la requête HTTP.
        
    Returns:
        Dict[str, Any]: Métadonnées de l'utilisateur connecté (username, role).
        
    Raises:
        HTTPException: Si le jeton est invalide, expiré ou si l'utilisateur n'existe pas.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Jeton d'authentification invalide ou expiré.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        # Décodage du jeton JWT avec notre clé secrète et algorithme défini
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        
        if username is None or role is None:
            raise credentials_exception
            
    except JWTError:
        raise credentials_exception
        
    # Vérification que l'utilisateur existe dans notre référentiel
    user = USER_DATABASE.get(username)
    if user is None:
        raise credentials_exception
        
    return {"username": username, "role": role}

def check_role(required_role: str):
    """
    Décorateur d'autorisation vérifiant que l'utilisateur connecté possède le rôle requis.
    
    Args:
        required_role (str): Le rôle minimal nécessaire (admin, employee, guest).
    """
    # Rangs hiérarchiques des rôles pour comparaison
    role_hierarchy = {"guest": 1, "employee": 2, "admin": 3}
    
    async def role_checker(current_user: dict = Depends(get_current_user)):
        user_role = current_user.get("role", "guest")
        
        user_rank = role_hierarchy.get(user_role, 1)
        required_rank = role_hierarchy.get(required_role, 1)
        
        if user_rank < required_rank:
            logger.warning(f"Refus d'accès : L'utilisateur '{current_user['username']}' (rôle: {user_role}) a tenté d'accéder à une ressource exigeant le rôle : '{required_role}'")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Vous ne disposez pas des privilèges nécessaires pour effectuer cette action."
            )
        return current_user
        
    return role_checker
