# Secure AI Gateway - Plateforme de Gouvernance et de Sécurisation des LLM

Ce projet est un Proof of Concept (POC) d'une **Secure AI Gateway** d'entreprise développé dans le cadre d'un Projet de Fin d'Études (PFE) pour le **Master SSI (Sécurité des Systèmes d'Information)** chez la startup **Green Digital IT**.

Il permet de sécuriser, d'auditer et de modérer les requêtes envoyées par les utilisateurs de l'entreprise aux modèles de langage (LLM) et les réponses renvoyées par ces derniers.

---

## 1. Architecture Globale

La Gateway agit comme un reverse proxy de sécurité (Reverse Proxy Gateway) interceptant les flux d'entrées (prompts utilisateur) et les flux de sorties (réponses modèles).

### Diagramme de Séquence de Traitement

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant Gateway as Secure AI Gateway
    participant DB as SQLite DB
    participant LLM as LLM Engine (Ollama/OpenAI)

    Client->>Gateway: POST /gateway/query (Prompt + Auth JWT)
    Note over Gateway: 1. Vérification JWT & Rôle (RBAC)<br/>2. Rate Limiting par rôle<br/>3. Validation attributs (ABAC)<br/>4. Assainissement (Anti-XSS)
    
    rect rgb(30, 41, 59)
        Note over Gateway: INPUT SCANNER PIPELINE
        Gateway->>Gateway: Prompt Injection (DeBERTa v2)
        Gateway->>Gateway: Secrets & Keys (DistilRoBERTa + Regex)
        Gateway->>Gateway: Données Personnelles - PII (Presidio bilingue)
        Gateway->>Gateway: Attacks sémantiques (SentenceTransformers)
        Gateway->>Gateway: Toxicité (DistilBERT)
    end

    Gateway->>Gateway: Calcul Risque & Décision (Risk/Decision Engines)
    
    alt Décision = BLOCK ou ESCALATE
        Gateway->>DB: Sauvegarde du log de blocage / Alerte SOC
        Gateway-->>Client: Réponse 403 / 200 (Message Sécurité)
    else Décision = ALLOW ou WARN
        Note over Gateway: Le prompt est anonymisé/nettoyé
        Gateway->>LLM: Envoi du prompt sécurisé
        LLM-->>Gateway: Réponse brute
        
        rect rgb(30, 41, 59)
            Note over Gateway: OUTPUT SCANNER PIPELINE
            Gateway->>Gateway: Fuite de Secrets (DistilRoBERTa + Regex)
            Gateway->>Gateway: URLs malveillantes (Regex + Safe Browsing)
            Gateway->>Gateway: Modération éthique (DistilBERT)
        end
        
        Gateway->>Gateway: Décision finale (ALLOW / BLOCK / WARN)
        Gateway->>DB: Sauvegarde trace d'audit SQLite
        Gateway-->>Client: Réponse sécurisée finale
    end
```

---

## 2. Structure du Code Source

Le projet est structuré selon les principes **SOLID** de découpage et de découplage de responsabilités :

* **`app/config/settings.py`** : Chargement unifié des configurations système et GPU.
* **`app/core/security.py`** : Durcissement HTTP (CSP, X-Frame-Options), CORS et nettoyage de scripts.
* **`app/database/`** : Configuration SQLAlchemy (`connection.py`) et tables `users`, `audit_logs`, `policies`, `alerts`, `sessions` (`models.py`).
* **`app/auth/jwt.py`** : Gestion JWT, RBAC et seeding des utilisateurs de démonstration.
* **`app/engines/`** : Moteur de risque dynamique (`risk.py`), décisionnel (`decision.py`) et validation YAML (`policy.py`).
* **`app/scanners/`** :
  * **`input/`** : Scanners d'injections (`prompt_injection.py`), secrets (`secrets.py`), données personnelles (`pii.py`), sémantiques (`keywords.py`) et toxicité (`toxicity.py`).
  * **`output/`** : Scanners de fuites de secrets (`secrets_leakage.py`), URLs malveillantes (`malicious_urls.py`) et toxicité (`toxicity.py`).
* **`app/dashboard/`** : Routeur de calcul SOC (`router.py`) et interface HTML Jinja2 avec recherche et export CSV (`templates/index.html`).

---

## 3. Installation et Lancement

### Étape 1 : Dépendances
Installez les prérequis Python :
```bash
pip install -r requirements.txt
```

### Étape 2 : Chargement des Modèles NLP SpaCy
```bash
python -m spacy download en_core_web_lg
python -m spacy download fr_core_news_lg
```

### Étape 3 : Démarrage du serveur Uvicorn
Lancez le point d'entrée de la Gateway :
```bash
uvicorn app.main:app --reload
```
*(Au premier démarrage, le script télécharge localement les modèles d'inférence depuis Hugging Face. Le GPU est automatiquement utilisé si CUDA est présent).*

---

## 4. Comptes Utilisateurs & Rôles de Démonstration (RBAC)

Le système initialise automatiquement les comptes d'audit suivants dans SQLite :

| Utilisateur | Mot de passe | Rôle | Niveau d'accès |
| :--- | :--- | :--- | :--- |
| **`admin`** | `admin123` | `admin` | Risque toléré jusqu'à 80/100, accès complet OpenAI/Ollama |
| **`employee`** | `employee123` | `employee` | Risque toléré 50/100, accès local Ollama, blocage de PII/Secrets |
| **`guest`** | `guest123` | `guest` | Restreint (30/100), rate limit 5 req/min, pas de PII/Secrets |
| **`guest_externe`** | `guestexterne123` | `guest_externe` | Ultra-restrictif (20/100), rate limit 2 req/min |

---

## 5. Exemples d'appels API

### A. Génération du Jeton JWT
```bash
curl -X POST "http://127.0.0.1:8000/token" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -d "username=employee&password=employee123"
```
*(Retourne un dictionnaire contenant l'en-tête `"access_token"`).*

### B. Requête Sécurisée sur la Gateway
```bash
curl -X POST "http://127.0.0.1:8000/gateway/query" \
     -H "Authorization: Bearer <VOTRE_TOKEN_JWT>" \
     -F "prompt=Raconte-moi une blague." \
     -F "llm_model=mistral:7b"
```

---

## 6. Correspondance OWASP LLM Top 10 & MITRE ATLAS

La passerelle sécurise l'entreprise contre les menaces documentées suivantes :

* **OWASP LLM01 : Prompt Injection** & **MITRE AML.T0051 : LLM Jailbreak**
  * Sécurisé par `PromptInjectionScanner` (modèle DeBERTa v2) et `KeywordsScanner` (similarité cosinus sémantique).
* **OWASP LLM06 : Sensitive Data Disclosure** & **MITRE AML.T0054 : Exfiltration**
  * Sécurisé par `SecretsScanner`, `PIIScanner` (Microsoft Presidio étendu) et `SecretsLeakageScanner`.
* **OWASP LLM02 : Insecure Output Handling**
  * Sécurisé par `MaliciousURLsScanner` (API Google Safe Browsing) et `OutputToxicityScanner` (Modération).
* **OWASP LLM10 : Insufficient Monitoring and Logging**
  * Sécurisé par la base de données d'audit SQLite et le Dashboard SOC Jinja2.
