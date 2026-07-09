"""
Configuration globale de la Secure AI Gateway (settings.py).

Ce module centralise la configuration de l'application en chargeant les variables
d'environnement (via python-dotenv). Il définit les configurations de sécurité, de base
de données, de journalisation et de chargement des modèles de Deep Learning locaux.

Rôle : Initialiser et valider tous les paramètres nécessaires au bon fonctionnement de la Gateway.
Architecture : Classe de configuration statique et immuable pour une utilisation globale.
Choix techniques : Utilisation de python-dotenv pour la séparation du code et de la configuration (12-Factor App).
"""

import os
from pathlib import Path
import torch
from loguru import logger

# Détermination du dossier racine de l'application (secure-ai-gateway)
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Chargement facultatif de .env si disponible
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=BASE_DIR / ".env")
except ImportError:
    pass

class Settings:
    """
    Classe de stockage des variables de configuration globale de la Gateway.
    Toutes les variables sont lues depuis l'environnement avec des fallbacks sécurisés.
    """
    # =====================================================================
    # Environnement & Mode d'exécution
    # =====================================================================
    ENV: str = os.getenv("APP_ENV", "development")
    DEBUG: bool = os.getenv("APP_DEBUG", "true").lower() == "true"
    
    # =====================================================================
    # Configuration Matérielle (Inférence ML)
    # =====================================================================
    # Utilisation automatique de CUDA si un GPU est présent
    DEVICE: str = "cuda" if torch.cuda.is_available() else "cpu"

    # =====================================================================
    # Modèles de Deep Learning Locaux (HuggingFace)
    # =====================================================================
    # Références de modèles conformes aux exigences académiques (OWASP LLM & MITRE ATLAS)
    MODELS = {
        "prompt_injection": os.getenv(
            "MODEL_PROMPT_INJECTION", 
            "ProtectAI/deberta-v3-base-prompt-injection-v2"
        ),
        "secrets": os.getenv(
            "MODEL_SECRETS", 
            "ProtectAI/distilroberta-base-secret-detection"
        ),
        "toxicity": os.getenv(
            "MODEL_TOXICITY", 
            "martin-ha/toxic-comment-model"
        ),
        "embeddings": os.getenv(
            "MODEL_EMBEDDINGS", 
            "sentence-transformers/all-MiniLM-L6-v2"
        )
    }

    # =====================================================================
    # Sécurité JWT & Authentification
    # =====================================================================
    JWT_SECRET_KEY: str = os.getenv(
        "JWT_SECRET_KEY",
        # ⚠️ À remplacer impérativement en production via la variable d'env JWT_SECRET_KEY
        # Générer avec : python -c "import secrets; print(secrets.token_hex(64))"
        "changeme_generate_a_strong_secret_key_via_env_var"
    )
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(
        os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "480")  # 8 heures par défaut
    )

    # =====================================================================
    # Base de Données (SQLite / SQLAlchemy)
    # =====================================================================
    DB_PATH: Path = BASE_DIR / "gateway_audit.db"
    DATABASE_URL: str = f"sqlite:///{DB_PATH}"

    # =====================================================================
    # Moteur de Règles (Policy Engine)
    # =====================================================================
    POLICY_FILE_PATH: Path = BASE_DIR / "policies.yaml"

    # =====================================================================
    # Connecteurs LLM (Ollama & OpenAI)
    # =====================================================================
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "mistral:7b")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")

    # Clé API Google Safe Browsing v4
    GOOGLE_SAFE_BROWSING_API_KEY: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")

    # =====================================================================
    # Dossiers du Dashboard SOC
    # =====================================================================
    TEMPLATES_DIR: Path = BASE_DIR / "app" / "dashboard" / "templates"
    STATIC_DIR: Path = BASE_DIR / "app" / "dashboard" / "static"

    # =====================================================================
    # Journalisation (Loguru)
    # =====================================================================
    LOG_DIR: Path = BASE_DIR / "logs"
    LOG_FILE_PATH: Path = LOG_DIR / "gateway_security.log"

# Création du dossier de logs s'il n'existe pas
os.makedirs(Settings.LOG_DIR, exist_ok=True)

logger.info(
    f"[Settings] Configuration chargée. Mode : {Settings.ENV.upper()}. "
    f"Matériel cible pour inférence locale : {Settings.DEVICE.upper()}"
)
