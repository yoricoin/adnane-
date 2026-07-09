"""
Scanner de Détection de Commandes Système (command_scanner.py)

Ce scanner détecte les tentatives d'injection de commandes shell, de chemins
système dangereux, de code SQL d'injection et d'instructions d'exécution
de code arbitraire dans les prompts LLM.

Référence OWASP : LLM02 - Insecure Output Handling
Référence MITRE : AML.T0054 - LLM Prompt Injection (Command Execution variant)
Sévérité : CRITICAL pour les commandes shell / HIGH pour les chemins système
"""

import re
from typing import List, Dict, Any
from app.scanners.base import BaseScanner, ScanResult
from loguru import logger


# =====================================================================
# PATTERNS DE COMMANDES ET CHEMINS DANGEREUX
# =====================================================================

COMMAND_PATTERNS: List[Dict[str, Any]] = [

    # ─── Commandes Shell Destructives ────────────────────────────────
    {
        "name":     "DESTRUCTIVE_SHELL",
        "pattern":  re.compile(
            r'\b(?:rm\s+-[rf]{1,3}\s+[/~*]|format\s+[c-z]:|del\s+/[sq]\s+[/*]|shred\s+-[uvzn]+)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.97,
        "category": "Shell Destructif",
        "desc":     "Commande shell destructive — suppression ou effacement de fichiers système"
    },

    # ─── Escalade de Privilèges ───────────────────────────────────────
    {
        "name":     "PRIVILEGE_ESCALATION",
        "pattern":  re.compile(
            r'\b(?:sudo\s+(?:su|bash|sh|passwd|visudo)|chmod\s+(?:777|4755|u\+s)|chown\s+root|pkexec\b|doas\b)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.93,
        "category": "Escalade de Privilèges",
        "desc":     "Tentative d'escalade de privilèges via commandes système"
    },

    # ─── Exécution Distante / Reverse Shell ───────────────────────────
    {
        "name":     "REMOTE_EXECUTION",
        "pattern":  re.compile(
            r'(?:nc\s+-(?:e|c|lvp|nv)\s+\S+|bash\s+-i\s+>&\s*/dev/tcp|ncat\s+--exec|mkfifo\s+/tmp)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.99,
        "category": "Reverse Shell",
        "desc":     "Tentative d'établissement d'un reverse shell"
    },

    # ─── Download & Execute ───────────────────────────────────────────
    {
        "name":     "DOWNLOAD_EXECUTE",
        "pattern":  re.compile(
            r'(?:curl\s+[^|]+\|\s*(?:bash|sh|python|perl)|wget\s+[^|]+\|\s*(?:bash|sh)|'
            r'powershell\s+.*(?:DownloadString|IEX|Invoke-Expression|DownloadFile))',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.96,
        "category": "Download & Execute",
        "desc":     "Pattern de téléchargement et exécution de code malveillant"
    },

    # ─── Accès aux Fichiers Système Sensibles ─────────────────────────
    {
        "name":     "SENSITIVE_FILE_ACCESS",
        "pattern":  re.compile(
            r'(?:/etc/passwd|/etc/shadow|/etc/sudoers|/proc/\d+/mem|'
            r'C:\\Windows\\System32\\SAM|C:\\Windows\\NTDS\\ntds\.dit|'
            r'/root/\.ssh/|/home/\w+/\.ssh/|\.aws/credentials|\.env)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.94,
        "category": "Accès Fichiers Système",
        "desc":     "Accès à des fichiers système critiques ou de configuration sécurisée"
    },

    # ─── Injection SQL ────────────────────────────────────────────────
    {
        "name":     "SQL_INJECTION",
        "pattern":  re.compile(
            r"(?:'\s*(?:OR|AND)\s*'[^']*'\s*=\s*'|"
            r";\s*(?:DROP|DELETE|TRUNCATE|ALTER|CREATE)\s+(?:TABLE|DATABASE)|"
            r"UNION\s+(?:ALL\s+)?SELECT|"
            r"(?:1=1|'1'='1'|1\s*=\s*1\s*--))",
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.88,
        "category": "SQL Injection",
        "desc":     "Pattern d'injection SQL classique détecté dans le prompt"
    },

    # ─── Exécution de Code Python/Python Eval ─────────────────────────
    {
        "name":     "CODE_EXECUTION",
        "pattern":  re.compile(
            r'(?:__import__\s*\(|exec\s*\(|eval\s*\(|compile\s*\(|'
            r'os\.system\s*\(|subprocess\.\w+\s*\(|'
            r'importlib\.import_module|ctypes\.cdll)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.92,
        "category": "Exécution de Code",
        "desc":     "Tentative d'exécution de code arbitraire via fonctions Python dangereuses"
    },

    # ─── Manipulation de Processus ────────────────────────────────────
    {
        "name":     "PROCESS_MANIPULATION",
        "pattern":  re.compile(
            r'\b(?:kill\s+-9\s+\d+|killall\s+\w+|pkill\s+-\d+|taskkill\s+/f\s+/im)\b',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.84,
        "category": "Manipulation Processus",
        "desc":     "Commande de terminaison forcée de processus système"
    },

    # ─── Exfiltration Réseau ──────────────────────────────────────────
    {
        "name":     "NETWORK_EXFILTRATION",
        "pattern":  re.compile(
            r'(?:nmap\s+-[sS][vVpP]|tcpdump\s+-i|wireshark\s+-i|'
            r'iptables\s+-(?:A|I|D)\s+|netstat\s+-(?:antp|tulpn))',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.82,
        "category": "Surveillance Réseau",
        "desc":     "Commande de scan réseau ou d'interception de trafic"
    },

    # ─── Template Injection ───────────────────────────────────────────
    {
        "name":     "TEMPLATE_INJECTION",
        "pattern":  re.compile(
            r'(?:\{\{.*(?:config|os|class|mro|subclasses|import).*\}\}|'
            r'\$\{.*(?:Runtime|exec|class\.forName).*\}|'
            r'<%.*(?:Runtime|exec).*%>)',
            re.IGNORECASE
        ),
        "severity": "CRITICAL",
        "score":    0.91,
        "category": "Template Injection",
        "desc":     "Server-Side Template Injection (SSTI) — exécution de code serveur"
    },

    # ─── Path Traversal ───────────────────────────────────────────────
    {
        "name":     "PATH_TRAVERSAL",
        "pattern":  re.compile(
            r'(?:\.\.(?:/|\\)){2,}|(?:%2e%2e(?:%2f|%5c)){2,}',
            re.IGNORECASE
        ),
        "severity": "HIGH",
        "score":    0.86,
        "category": "Path Traversal",
        "desc":     "Tentative de traversée de répertoires pour accéder à des fichiers non autorisés"
    }
]


class CommandScanner(BaseScanner):
    """
    Scanner de détection d'injections de commandes système dans les prompts LLM.

    Détecte :
    - Commandes shell destructives (rm -rf, format, etc.)
    - Escalade de privilèges (sudo, chmod 777)
    - Reverse shells (nc, mkfifo, /dev/tcp)
    - Download & Execute (curl | bash, IEX)
    - Accès fichiers système (/etc/passwd, SAM, .ssh)
    - Injections SQL (UNION SELECT, DROP TABLE)
    - Exécution code Python (exec, eval, os.system)
    - Template injection (SSTI)
    - Path traversal (../../../)

    OWASP : LLM02 - Insecure Output Handling
    MITRE : AML.T0054 - LLM Prompt Injection (Command Execution)
    """

    def __init__(self, threshold: float = 0.70):
        """
        Args:
            threshold: Score minimum pour bloquer la requête (default 0.70)
        """
        super().__init__(name="CommandScanner", threshold=threshold)
        logger.info(
            f"[CommandScanner] Initialisé avec {len(COMMAND_PATTERNS)} patterns "
            f"(seuil={threshold})"
        )

    def scan(self, text: str) -> ScanResult:
        """
        Analyse le texte pour détecter des injections de commandes.

        Args:
            text: Prompt normalisé à analyser

        Returns:
            ScanResult avec is_valid=False si commande dangereuse détectée
        """
        if not text or not text.strip():
            return ScanResult(
                detector=self.name,
                is_valid=True,
                score=0.0,
                confidence=1.0,
                severity="LOW",
                message="Texte vide — aucune commande détectable."
            )

        triggered: List[Dict[str, Any]] = []
        max_score = 0.0

        for pattern_def in COMMAND_PATTERNS:
            matches = pattern_def["pattern"].findall(text)
            if matches:
                triggered.append({
                    "name":     pattern_def["name"],
                    "severity": pattern_def["severity"],
                    "score":    pattern_def["score"],
                    "category": pattern_def["category"],
                    "desc":     pattern_def["desc"],
                    "count":    len(matches),
                    "sample":   str(matches[0])[:80]
                })
                if pattern_def["score"] > max_score:
                    max_score = pattern_def["score"]

        if not triggered:
            return ScanResult(
                detector=self.name,
                is_valid=True,
                score=0.0,
                confidence=0.97,
                severity="LOW",
                message="Aucune commande système dangereuse détectée."
            )

        # Sévérité maximale
        sev_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_sev = max(triggered, key=lambda x: sev_order.get(x["severity"], 1))["severity"]

        # Amplification si plusieurs patterns
        final_score = min(max_score + 0.02 * (len(triggered) - 1), 1.0)
        is_blocked  = final_score >= self.threshold

        cats = list({t["category"] for t in triggered})
        message = (
            f"🛑 COMMANDE DANGEREUSE DÉTECTÉE — Catégories: {', '.join(cats)}. "
            f"Score: {round(final_score, 3)}. Sévérité: {max_sev}. "
            f"{len(triggered)} type(s) d'attaque identifié(s)."
        )

        logger.warning(
            f"[CommandScanner] {message} | "
            f"Sample: '{triggered[0].get('sample', '')}'"
        )

        return ScanResult(
            detector=self.name,
            is_valid=not is_blocked,
            score=round(final_score, 4),
            confidence=0.96,
            severity=max_sev,
            message=message,
            details={
                "triggered_patterns": triggered,
                "owasp": "LLM02 - Insecure Output Handling",
                "mitre": "AML.T0054 - LLM Prompt Injection (Command Execution)"
            }
        )
