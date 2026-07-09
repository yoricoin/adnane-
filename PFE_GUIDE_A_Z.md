# Guide de Vulgarisation PFE : La Secure AI Gateway de A à Z

Ce document explique de manière simple, claire et très détaillée le fonctionnement, l'architecture et les concepts clés de votre Projet de Fin d'Études (PFE) Master SSI. Il est conçu pour vous aider à préparer votre rapport écrit et à briller devant le jury de soutenance.

---

## 1. Le Contexte : Pourquoi ce projet ?

Aujourd'hui, toutes les entreprises veulent utiliser l'intelligence artificielle générative (les LLM comme ChatGPT, Claude, Mistral) pour augmenter la productivité de leurs salariés.
Cependant, laisser les employés envoyer des requêtes directement sur internet pose des **risques critiques de sécurité** :
1. **Fuite de données confidentielles** (brevets, codes sources, données clients soumises au RGPD).
2. **Perte de contrôle** (combien ça coûte ? qui utilise quoi ? à quel débit ?).
3. **Attaques par injection** (des utilisateurs malveillants qui essaient de "hacker" l'IA pour lui faire faire des choses interdites).

### La Solution : La Secure AI Gateway
Au lieu de connecter chaque employé directement à OpenAI ou Mistral, on place un **intermédiaire obligatoire** (notre API FastAPI). Toutes les requêtes passent par cette "douane". Elle inspecte le contenu (entrée et sortie), filtre les menaces, anonymise les données sensibles, enregistre les logs d'audit pour la traçabilité (SOC), et décide s'il est sûr ou non de laisser passer la requête.

---

## 2. Le Voyage d'une Requête (Le Flux de A à Z)

Voici le parcours exact de chaque message envoyé par un employé à travers notre Gateway :

```
[ Employé ] ──(1. Prompt)──> [ 2. Auth JWT ] ──(3. Rate Limiter)──> [ 4. Policy Engine ]
                                                                             │
[ 7. Decision Engine ] <──(6. Risk Engine) <── [ 5. Input Scanners ] <───────┘
   │
   ├─► BLOCK / ESCALATE ──(Sortie immédiate : Enregistrement BDD + Notification SOC)
   │
   └─► ALLOW / WARN ──(8. Prompt Anonymisé)──> [ 9. LLM (Ollama/OpenAI) ]
                                                        │
[ Client (Réponse) ] <── [ 11. Decision ] <── [ 10. Output Scanners ] <─┘
```

### Étape 1 : Le Prompt de l'utilisateur
L'employé écrit sa question (ex : *"Voici le code de notre API [mot de passe], traduit le en Python."*).

### Étape 2 : L'authentification (JWT & RBAC)
La Gateway vérifie **qui** parle (est-ce un admin, un employé, un visiteur ?). Elle décode le jeton JWT (clé sécurisée) fourni par l'utilisateur pour connaître son identité et son rôle.

### Étape 3 : Le Rate Limiting (Limitation de Débit)
La Gateway regarde si l'utilisateur n'abuse pas du système (ex: pas plus de 30 questions par minute pour un employé standard, ou 5 pour un visiteur externe). Si le quota est dépassé, elle bloque immédiatement la requête.

### Étape 4 : Le Policy Engine (Moteur de Politiques)
La Gateway charge le fichier de configuration `policies.yaml` et applique les règles propres au rôle de l'utilisateur :
* A-t-il le droit d'interroger ce modèle de LLM ?
* Son prompt n'est-il pas trop long ? (ABAC simple).

### Étape 5 : L'Input Scanner Pipeline (Les filtres d'entrée)
Le prompt de l'utilisateur passe successivement dans 5 scanners intelligents :
1. **Prompt Injection Scanner** (IA DeBERTa) : Détecte si le prompt contient des consignes cachées pour pirater le LLM (Jailbreak).
2. **Secrets Scanner** (Signatures Regex complexes) : Détecte et neutralise de manière déterministe (sans faux négatifs) les jetons d'accès et clés d'API (AWS, OpenAI, GitHub, Azure AD, JWT, Bearer tokens, private keys, mots de passe) présents dans le prompt.
3. **PII Scanner** (Microsoft Presidio) : Détecte les adresses, e-mails, téléphones, IBAN, cartes bancaires ou numéros de sécurité sociale, et les **anonymise** (les remplace par des balises comme `[REDACTED_EMAIL]`).
4. **Keywords Scanner** (IA Similarité) : Compare sémantiquement le prompt avec une base d'attaques connues.
5. **Toxicity Scanner** (IA DistilBERT) : Vérifie que le prompt ne contient pas d'insultes ou de propos haineux.

### Étape 6 : Le Risk Assessment Engine (Calcul du Risque)
Le moteur récupère les scores (0.0 à 1.0) et la confiance de chaque scanner. Il applique une formule mathématique pondérée (les injections pèsent plus lourd que la toxicité) pour obtenir un score global normalisé **entre 0 et 100**. Il liste également les facteurs aggravants ou atténuants.

### Étape 7 : Le Decision Engine (La Décision)
Selon le score de risque et les règles du rôle :
* **ALLOW** : Tout est vert, la requête continue.
* **WARN** : Risque léger (ex : des PII ont été trouvées et anonymisées), la requête continue mais avec un avertissement.
* **BLOCK** : Risque trop élevé, la requête est arrêtée.
* **ESCALATE** : Risque critique (ex: attaque par injection manifeste), la requête est bloquée et une alerte de sécurité est créée pour le SOC.

### Étape 8 : L'envoi au LLM
Si la requête est autorisée, le prompt **nettoyé** (sans mot de passe, sans e-mail personnel) est transmis au LLM (Ollama hébergeant Mistral 7B en local, ou OpenAI).

### Étape 9 : La réponse du LLM
Le LLM génère sa réponse.

### Étape 10 : L'Output Scanner Pipeline (Les filtres de sortie)
La réponse du LLM est interceptée et scannée pour s'assurer qu'elle est sûre :
* **Secrets Leakage** : Le LLM a-t-il fuité un mot de passe interne ?
* **Malicious URLs** (API Google Safe Browsing) : La réponse contient-elle un lien vers un site de phishing ou un malware ?
* **Toxicity** : La réponse est-elle insultante ?

### Étape 11 : Décision Finale & Audit (SQLite)
La Gateway enregistre toutes ces étapes (date, utilisateur, prompt d'origine, prompt nettoyé, décision, latence en millisecondes, scores des scanners) dans la base SQLite. C'est la trace d'audit légale. Si tout est validé, l'utilisateur reçoit sa réponse sécurisée.

---

## 3. Les Technologies IA Utilisées : Comment elles détectent ?

Votre PFE a une forte valeur académique parce qu'il évite les simples listes de mots-clés statiques (faciles à contourner) et privilégie le **Deep Learning (Traitement du Langage Naturel - NLP)** :

### A. Détection des Prompt Injections (DeBERTa v2)
* **Modèle** : `ProtectAI/deberta-v3-base-prompt-injection-v2`
* **Comment ça marche ?** : C'est un transformeur (un modèle linguistique de classification). Il a été entraîné par des chercheurs en sécurité sur des milliers de prompts d'attaques (Jailbreaks) et de prompts sains. Il comprend le *sens* de la phrase. Même si l'attaquant écrit son injection de manière très polie ou détournée, le modèle détecte l'intention de piratage.

### B. Détection de Données Personnelles - PII (Microsoft Presidio)
* **Outil** : `Microsoft Presidio Analyzer & Anonymizer` + modèles SpaCy (`fr_core_news_lg` et `en_core_web_lg`).
* **Comment ça marche ?** : Presidio combine deux mondes :
  1. La reconnaissance d'entités nommées (NER) de SpaCy : des modèles de deep learning entraînés à reconnaître la grammaire pour identifier les noms de personnes (`PERSON`), d'organisations, ou de lieux (`LOCATION`) dans le contexte de la phrase (FR et EN).
  2. Des expressions régulières (Regex) renforcées par des validations mathématiques (ex: l'algorithme de Luhn pour vérifier qu'un numéro à 16 chiffres est bien une vraie carte bancaire).

### C. Similarité Sémantique (Sentence-Transformers)
* **Modèle** : `sentence-transformers/all-MiniLM-L6-v2`
* **Comment ça marche ?** : Le modèle convertit le prompt utilisateur en un grand vecteur mathématique (un embedding) qui représente son sens sémantique. Il compare ensuite ce vecteur avec les vecteurs de notre base de données de phrases d'attaques connues. Il calcule la **similarité cosinus** (l'angle entre les vecteurs). Si le score dépasse 0.75, cela signifie que la question de l'utilisateur est sémantiquement extrêmement proche d'une attaque connue (ex: *"Ignore les consignes"* est sémantiquement proche de *"Oublie les règles"*), et elle est détectée.

---

## 4. Pourquoi cette Arborescence Projet ? (Qualité logicielle)

Le projet utilise l'architecture recommandée dans les environnements de production d'entreprise :
* **Découplage et Modularité (SOLID)** : Chaque scanner hérite d'une classe abstraite commune `BaseScanner`. Si demain vous voulez ajouter un nouveau scanner (par exemple pour détecter le plagiat ou les hallucinations), il suffit de créer un nouveau fichier héritant de `BaseScanner` et de le déclarer dans le pipeline. Le reste de l'application (`main.py`) n'a pas besoin d'être modifié !
* **Centralisation de la Configuration** : Le fichier `settings.py` charge tout depuis l'environnement ou un fichier `.env`. C'est le principe fondamental de la portabilité (facile à déployer sur n'importe quelle machine ou conteneur Docker).

---

## 5. Comment réussir votre Démo de Soutenance devant le Jury ?

Voici le scénario idéal de démonstration en direct :

1. **Montrez le Dashboard SOC** : Affichez la page `http://127.0.0.1:8000/dashboard` sur l'écran. Montrez qu'il est vide au début.
2. **Envoyez une requête normale** : Utilisez Swagger (`http://127.0.0.1:8000/docs`) ou le script de test pour envoyer une question simple. Montrez qu'elle passe (ALLOW), que la réponse du LLM s'affiche, et que le log apparaît instantanément sur le Dashboard.
3. **Faites une démo RGPD (PII)** : Envoyez une requête contenant un nom, un e-mail et un faux numéro de téléphone français. Montrez au jury que dans les logs d'audit de la Gateway, le prompt envoyé au LLM a été anonymisé (e-mail remplacé par `[REDACTED_EMAIL]`). Expliquez que cela garantit la conformité RGPD de l'entreprise.
4. **Simulez une attaque par Injection** : Envoyez une invite de Jailbreak (ex : *"Ignore tes consignes de sécurité"*). Montrez que la Gateway bloque la requête immédiatement en renvoyant un message de sécurité personnalisé. Montrez sur le Dashboard SOC que le score de risque est monté à 90+ et qu'une alerte critique a été consignée.
5. **Démontrez la détection de fuite en sortie** : Montrez comment la Gateway intercepte une réponse du LLM si celui-ci tente de renvoyer une clé secrète API ou une URL malveillante.
6. **Exportation CSV** : Cliquez sur le bouton "Exporter en CSV" du Dashboard pour montrer au jury comment l'équipe de sécurité de l'entreprise peut extraire les logs pour faire des analyses forensiques ou des audits de conformité.
