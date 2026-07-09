# =====================================================================
# Dockerfile pour le déploiement de la Secure AI Gateway (POC PFE)
# =====================================================================

# Image de base Python 3.10 légère
FROM python:3.10-slim

# Configuration des variables d'environnement pour éviter l'écriture de fichiers .pyc
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Définition du répertoire de travail dans le conteneur
WORKDIR /gateway

# Installation des dépendances système nécessaires pour le compilation de packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copie et installation des prérequis Python
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Téléchargement des modèles linguistiques SpaCy requis par Presidio (PII)
RUN python -m spacy download fr_core_news_lg && \
    python -m spacy download en_core_web_lg

# Copie du reste du code de l'application
COPY . .

# Exposition du port d'écoute de la Gateway (FastAPI)
EXPOSE 8000

# Commande de démarrage par défaut de la Gateway
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
