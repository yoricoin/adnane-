# Bilan du Projet - Secure AI Gateway (PFE) - Mise à jour

Ce document résume l'intégralité du travail réalisé, l'architecture mise en œuvre, les corrections de bugs apportées ainsi que les instructions pour exécuter vos démonstrations.

---

## 🚀 Fonctionnalités Clés Implémentées

### 1. Contrôle d'Accès & Gouvernance (RBAC / JWT)
*   **Système d'authentification JWT** : Hachage sécurisé des mots de passe avec `bcrypt` et génération de tokens JWT conformes aux bonnes pratiques OWASP.
*   **Politiques basées sur les rôles (`policies.yaml`)** : Gestion fine des droits de 4 rôles par défaut : `admin`, `employee`, `guest`, et `guest_externe`. Chaque rôle dispose de :
    *   Ses propres limitations de requêtes par minute (Rate Limiting).
    *   Ses scanners de sécurité autorisés et actifs.
    *   Son seuil de risque maximal toléré.

### 2. Espace de Gestion d'Accès des Employés (Nouveau)
*   **10 Employés pré-créés en base de données** : 
    *   5 Employés actifs/autorisés d'office (`alice_martin`, `bob_legrand`, etc.).
    *   5 Employés en attente d'approbation (`florent_petit`, `guillaume_roux`, etc.).
*   **Panel d'Administration des Employés** : Intégré au bas du Dashboard SOC (`/dashboard`). L'administrateur peut :
    *   **Accepter/Approuver** un employé en attente (ce qui lui permet de se connecter).
    *   **Supprimer/Bannir** un employé (ce qui détruit son compte et révoque ses accès).
*   **Blocage des comptes suspendus** : Toute tentative de connexion JWT par un utilisateur non-approuvé renvoie une erreur HTTP 403.

### 3. Espace de Travail des Employés & Todo List (Nouveau)
*   **Todo List d'entreprise** : Intégrée sur le côté gauche du Chat Sandbox (`/dashboard/chat`).
*   **Modélisation ORM SQLite** : Création d'une table SQL `todos` connectée par clé étrangère à la table `users`.
*   **Endpoints REST complets** : Ajout des routes FastAPI pour lister, ajouter, basculer (compléter/rétablir) et supprimer des tâches, toutes sécurisées par le token JWT de l'employé connecté.

### 4. Moteurs d'Évaluation de Sécurité
*   **Risk Engine (`risk.py`)** : Moteur d'évaluation qui calcule dynamiquement un score de risque normalisé de 0 à 100 en agrégeant les signaux de tous les scanners activés, en tenant compte des facteurs aggravants.
*   **Decision Engine (`decision.py`)** : Prend la décision finale de routage en 4 niveaux : `ALLOW`, `WARN`, `BLOCK`, `ESCALATE`.

### 5. Scanners de Sécurité (Pipeline Entrée/Sortie)
*   **Entrée** : Prompt Injections (NLP DeBERTa-v2), Données Personnelles - PII (Presidio bilingue), Fuites de Secrets (Regex optimisées), Propos Toxiques (DistilBERT), Similarité Sémantique (Sentence-Transformers).
*   **Sortie** : Fuites de Secrets en sortie, URLs Malveillantes, Modération Éthique.

---

## 🛠️ Bugs Critiques Résolus (Maintenance Réalisée)

1.  **Erreur d'accès à l'API de Secrets (Hugging Face 401)** : Remplacement du modèle de détection NLP obsolète par un scanner Regex optimisé.
2.  **Résolution des faux positifs PII** : Restructuration du scanner Presidio/SpaCy pour se concentrer uniquement sur les entités structurelles sensibles.
3.  **Résolution du bug de détection de Toxicité** : Correction du classificateur de toxicité pour lequel la chaîne de texte "NON-TOXIC" déclenchait à tort une alerte.
4.  **Calcul de Risque optimisé** : Le pire signal n'est évalué que sur les scanners ayant effectivement échoué (`is_valid == False`).
5.  **Simulation de LLM dynamique** : Le mode POC (lorsqu'Ollama est injoignable) renvoie désormais des réponses saines pour les prompts sains, et n'injecte des données de test de fuite que si vous demandez explicitement de tester une fuite.

---

## 🖥️ Comment faire une démonstration en direct ?

### Scénario 1 : Le point de vue de l'Employé (Chat & Todo List)
1. Allez sur **`http://127.0.0.1:8000/dashboard/chat`**.
2. Vous êtes connecté par défaut sous l'identité de l'utilisateur `employee`.
3. **Testez la Todo List** : Ajoutez une tâche (ex: *"Rédiger le rapport de sécurité"*), cochez-la ou supprimez-la. Tout se met à jour en base de données en direct !
4. **Testez le Chatbot** : Posez des questions saines ou utilisez les suggestions dangereuses pour voir les rejets de sécurité en direct.

### Scénario 2 : Le point de vue de l'Administrateur (Approbations & SOC)
1. Allez sur **`http://127.0.0.1:8000/dashboard`**.
2. **SOC Dashboard** : Vous voyez les métriques de sécurité des requêtes envoyées par vos employés.
3. **Administration des Employés** : Tout en bas de la page, vous voyez la liste des 10 employés.
    *   Vous voyez les employés en attente (ex: `florent_petit`).
    *   Cliquez sur **`Accepter ✓`** ➔ Le compte passe à l'état "Actif".
    *   Cliquez sur **`Supprimer ✗`** ➔ Le compte est révoqué et disparaît de la base de données.
