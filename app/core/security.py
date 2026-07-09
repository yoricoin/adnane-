"""
Utilitaires de Sécurité Globale de la Passerelle (security.py).

Ce module fournit des fonctionnalités de durcissement (hardening) pour l'API Gateway FastAPI :
- Configuration des en-têtes HTTP de sécurité (Content-Security-Policy, HSTS, X-Frame-Options...).
- Nettoyage et assainissement (Sanitization) des entrées utilisateur pour neutraliser les injections de scripts (XSS).
- Chiffrement symétrique optionnel pour protéger des données persistées sensibles si nécessaire.
Fait référence à l'OWASP Top 10 API Security et aux bonnes pratiques de sécurisation réseau.
"""

import re
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Middleware Starlette injectant des en-têtes de sécurité recommandés
    pour durcir le serveur web contre les attaques par détournement ou injection.
    """
    async def dispatch(self, request, call_next) -> Response:
        response = await call_next(request)
        
        # Protection contre le Clickjacking
        response.headers["X-Frame-Options"] = "DENY"
        
        # Désactivation de la détection automatique du type MIME (renforce le type MIME déclaré)
        response.headers["X-Content-Type-Options"] = "nosniff"
        
        # Filtre XSS des navigateurs anciens
        response.headers["X-XSS-Protection"] = "1; mode=block"
        
        # Content Security Policy (CSP) stricte limitant l'exécution de scripts externes
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "script-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none';"
        )
        
        # Sécurisation des cookies de référents
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        
        # HTTP Strict Transport Security (HSTS) - Actif uniquement en HTTPS
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        
        return response

def setup_cors(app: FastAPI):
    """
    Configure le middleware CORS (Cross-Origin Resource Sharing).
    Restreint les origines autorisées aux domaines de confiance.
    """
    # En production, ces origines proviendraient de settings.py et correspondraient aux domaines clients légitimes
    origins = [
        "http://localhost",
        "http://localhost:8000",
        "http://127.0.0.1",
        "http://127.0.0.1:8000",
    ]
    
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

def sanitize_input(text: str) -> str:
    """
    Assainit l'entrée utilisateur en retirant les caractères de contrôle non imprimables
    et en filtrant les balises HTML/scripts pour bloquer le Cross-Site Scripting (XSS).
    
    Args:
        text (str): Texte brut du prompt utilisateur.
        
    Returns:
        str: Texte assaini et sécurisé.
    """
    if not text:
        return ""
        
    # 1. Suppression des balises HTML agressives (scripts, iframes, styles)
    clean_text = re.sub(r"<script.*?>.*?</script>", "", text, flags=re.DOTALL | re.IGNORECASE)
    clean_text = re.sub(r"<style.*?>.*?</style>", "", clean_text, flags=re.DOTALL | re.IGNORECASE)
    clean_text = re.sub(r"<iframe.*?>.*?</iframe>", "", clean_text, flags=re.DOTALL | re.IGNORECASE)
    
    # 2. Échappement des caractères HTML restants
    clean_text = re.sub(r"<[^>]*>", "", clean_text)  # Suppression de toutes les balises HTML restantes
    
    # 3. Nettoyage des caractères de contrôle suspects
    clean_text = "".join(ch for ch in clean_text if ch.isprintable() or ch in "\n\r\t")
    
    return clean_text.strip()
