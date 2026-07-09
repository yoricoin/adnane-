"""
Gestion de la Connexion à la Base de Données (connection.py).

Ce module initialise le moteur SQLAlchemy pour la base de données SQLite locale,
configure la fabrique de sessions (SessionLocal) et fournit des générateurs de sessions
pour l'injection de dépendances de FastAPI.
"""

from typing import Generator
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from app.config.settings import Settings
from loguru import logger

# Création du moteur SQLAlchemy connecté à notre base SQLite locale
engine = create_engine(
    Settings.DATABASE_URL, 
    connect_args={"check_same_thread": False}  # Requis pour SQLite et l'exécution asynchrone
)

# Configuration de la fabrique de sessions
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Classe de base ORM déclarative
Base = declarative_base()

def get_db() -> Generator[Session, None, None]:
    """
    Générateur de session de base de données à utiliser comme dépendance FastAPI.
    Garantit la libération des connexions après chaque appel API.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db():
    """
    Initialise la base de données en créant l'ensemble des tables définies
    dans les modèles ORM si elles n'existent pas déjà.
    """
    try:
        # Importation tardive pour éviter les dépendances circulaires
        from app.database.models import Base as ModelsBase
        ModelsBase.metadata.create_all(bind=engine)
        logger.info("[Database] Connexion et tables initialisées avec succès.")
    except Exception as e:
        logger.critical(f"[Database] Erreur fatale d'initialisation de la BDD : {e}")
        raise e
