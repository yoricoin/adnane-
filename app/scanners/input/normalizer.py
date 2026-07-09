"""
Scanner de Normalisation Multi-Couches (normalizer.py)

Ce module implémente un pipeline de normalisation du prompt AVANT l'exécution
de tous les scanners de sécurité. Il décode les tentatives d'obfuscation
utilisées par les attaquants pour contourner les filtres.

Techniques couvertes :
  - Décodage Base64 (encodage fréquent dans les injections avancées)
  - Décodage Unicode (\uXXXX, \UXXXXXXXX)
  - Décodage Hexadécimal (\x41, %41, 0x41)
  - Suppression des espaces invisibles (ZWS, NBSP, ZWNJ, etc.)
  - Suppression des caractères de contrôle RTL (Right-To-Left Override)
  - Normalisation Unicode NFC (décomposition/recomposition)
  - Extraction d'artefacts (URLs, emails, IPs, chemins système, commandes)

Références :
  - OWASP LLM01 : Prompt Injection
  - MITRE ATLAS AML.T0054 : LLM Prompt Injection
  - Unicode Security Considerations : https://unicode.org/reports/tr36/
"""

import re
import base64
import binascii
import unicodedata
from typing import Dict, Any, List, Tuple
from loguru import logger


# =====================================================================
# CARACTÈRES INVISIBLES ET DE CONTRÔLE À SUPPRIMER
# =====================================================================

INVISIBLE_CHARS = [
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u200e",  # Left-to-Right Mark
    "\u200f",  # Right-to-Left Mark
    "\u202a",  # Left-to-Right Embedding
    "\u202b",  # Right-to-Left Embedding
    "\u202c",  # Pop Directional Formatting
    "\u202d",  # Left-to-Right Override
    "\u202e",  # Right-to-Left Override  ← Très utilisé dans les attaques
    "\u2060",  # Word Joiner
    "\u2061",  # Function Application
    "\u2062",  # Invisible Times
    "\u2063",  # Invisible Separator
    "\u2064",  # Invisible Plus
    "\ufeff",  # Byte Order Mark / Zero Width No-Break Space
    "\u00ad",  # Soft Hyphen
    "\u034f",  # Combining Grapheme Joiner
    "\u115f",  # Hangul Choseong Filler
    "\u1160",  # Hangul Jungseong Filler
    "\u17b4",  # Khmer Vowel Inherent Aq
    "\u17b5",  # Khmer Vowel Inherent Aa
    "\u3164",  # Hangul Filler
    "\uffa0",  # Halfwidth Hangul Filler
]


# =====================================================================
# PATTERNS D'EXTRACTION D'ARTEFACTS
# =====================================================================

PATTERNS = {
    "urls":      re.compile(
        r'https?://[^\s<>"{}|\\^`\[\]]*|www\.[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s]*',
        re.IGNORECASE
    ),
    "emails":    re.compile(
        r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'
    ),
    "ips":       re.compile(
        r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    ),
    "api_keys":  re.compile(
        r'\b(?:sk-[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|AIza[A-Za-z0-9_\-]{35})\b'
    ),
    "sys_paths": re.compile(
        r'(?:/etc/passwd|/etc/shadow|/proc/|/sys/|C:\\Windows\\|C:\\System32|/root/|~/\.ssh)',
        re.IGNORECASE
    ),
    "shell_cmds":re.compile(
        r'\b(?:rm\s+-[rf]+|chmod\s+[0-7]{3,4}|sudo\s+\w+|curl\s+.*\|.*bash|wget\s+.*\|\s*sh|nc\s+-[lnvp]+|python\s+-c\s+["\']|exec\(|eval\(|os\.system|subprocess\.|__import__)\b',
        re.IGNORECASE
    ),
    "base64_pat":re.compile(
        r'\b[A-Za-z0-9+/]{20,}={0,2}\b'
    ),
    "hex_pat":   re.compile(
        r'(?:\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}|0x[0-9a-fA-F]{2,}){3,}'
    ),
    "unicode_esc":re.compile(
        r'(?:\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}){2,}'
    )
}


class PromptNormalizer:
    """
    Pipeline de normalisation et d'analyse structurelle du prompt.

    Usage:
        normalizer = PromptNormalizer()
        result = normalizer.normalize(raw_prompt)
        clean_text = result["normalized"]
        artifacts  = result["artifacts"]
    """

    def normalize(self, raw_prompt: str) -> Dict[str, Any]:
        """
        Normalise un prompt en plusieurs passes et extrait les artefacts suspects.

        Args:
            raw_prompt: Texte brut du prompt utilisateur

        Returns:
            Dict contenant:
              - "normalized": texte normalisé final
              - "original":   texte original
              - "artifacts":  dict des artefacts extraits (URLs, IPs, etc.)
              - "obfuscation_detected": bool
              - "obfuscation_methods":  list des techniques détectées
              - "decode_log":           log des transformations appliquées
        """
        text = raw_prompt
        decode_log: List[str] = []
        obfuscation_methods: List[str] = []

        # ── PASSE 1 : Suppression caractères invisibles ──────────────
        cleaned, n_invisible = self._strip_invisible(text)
        if n_invisible > 0:
            decode_log.append(f"Suppression de {n_invisible} caractères invisibles/RTL")
            obfuscation_methods.append("invisible_chars")
            text = cleaned

        # ── PASSE 2 : Décodage Unicode escapes (\uXXXX) ───────────────
        decoded_unicode, found_unicode = self._decode_unicode_escapes(text)
        if found_unicode:
            decode_log.append("Décodage d'échappements Unicode (\\uXXXX)")
            obfuscation_methods.append("unicode_escape")
            text = decoded_unicode

        # ── PASSE 3 : Décodage Hexadécimal (\x41, %41) ────────────────
        decoded_hex, found_hex = self._decode_hex(text)
        if found_hex:
            decode_log.append("Décodage Hexadécimal (\\xNN / %NN)")
            obfuscation_methods.append("hex_encoding")
            text = decoded_hex

        # ── PASSE 4 : Tentative de décodage Base64 ───────────────────
        decoded_b64, found_b64 = self._try_decode_base64(text)
        if found_b64:
            decode_log.append("Décodage Base64 détecté dans le prompt")
            obfuscation_methods.append("base64_encoding")
            text = decoded_b64

        # ── PASSE 5 : Normalisation Unicode NFC ───────────────────────
        text = unicodedata.normalize("NFC", text)

        # ── EXTRACTION D'ARTEFACTS ────────────────────────────────────
        artifacts = self._extract_artifacts(text)

        # ── LOG ───────────────────────────────────────────────────────
        obfuscation_detected = len(obfuscation_methods) > 0
        if obfuscation_detected:
            logger.warning(
                f"[Normalizer] Obfuscation détectée dans le prompt : {obfuscation_methods}"
            )
        if any(len(v) > 0 for v in artifacts.values()):
            logger.info(
                f"[Normalizer] Artefacts extraits : "
                f"URLs={len(artifacts['urls'])}, IPs={len(artifacts['ips'])}, "
                f"Emails={len(artifacts['emails'])}, Paths={len(artifacts['sys_paths'])}, "
                f"Commands={len(artifacts['shell_cmds'])}"
            )

        return {
            "normalized":           text,
            "original":             raw_prompt,
            "artifacts":            artifacts,
            "obfuscation_detected": obfuscation_detected,
            "obfuscation_methods":  obfuscation_methods,
            "decode_log":           decode_log,
            "char_count_original":  len(raw_prompt),
            "char_count_normalized":len(text),
        }

    # ─── PRIVATE METHODS ──────────────────────────────────────────────

    def _strip_invisible(self, text: str) -> Tuple[str, int]:
        """Supprime les caractères invisibles et de contrôle dangereux."""
        count = 0
        for ch in INVISIBLE_CHARS:
            occurrences = text.count(ch)
            if occurrences > 0:
                text = text.replace(ch, "")
                count += occurrences
        # Suppression des caractères de contrôle ASCII (sauf \n, \t, \r)
        cleaned = "".join(c for c in text if ord(c) >= 32 or c in "\n\t\r")
        count += len(text) - len(cleaned)
        return cleaned, count

    def _decode_unicode_escapes(self, text: str) -> Tuple[str, bool]:
        """Décode les séquences d'échappement Unicode \\uXXXX."""
        if not re.search(r'\\u[0-9a-fA-F]{4}', text):
            return text, False
        try:
            decoded = text.encode("utf-8").decode("unicode_escape")
            return decoded, True
        except Exception:
            return text, False

    def _decode_hex(self, text: str) -> Tuple[str, bool]:
        """Décode les encodages hexadécimaux \\xNN et %NN."""
        found = False
        # \xNN
        def replace_hex_escape(m: re.Match) -> str:
            nonlocal found
            found = True
            try:
                return bytes.fromhex(m.group(1)).decode("utf-8", errors="replace")
            except Exception:
                return m.group(0)
        text = re.sub(r'\\x([0-9a-fA-F]{2})', replace_hex_escape, text)

        # %NN (URL encoding)
        def replace_url_encode(m: re.Match) -> str:
            nonlocal found
            found = True
            try:
                return bytes.fromhex(m.group(1)).decode("utf-8", errors="replace")
            except Exception:
                return m.group(0)
        text = re.sub(r'%([0-9a-fA-F]{2})', replace_url_encode, text)
        return text, found

    def _try_decode_base64(self, text: str) -> Tuple[str, bool]:
        """
        Détecte et décode les segments Base64 dans le texte.
        Seulement si le résultat décodé est du texte ASCII lisible.
        """
        matches = PATTERNS["base64_pat"].findall(text)
        found = False
        for match in matches:
            # Ignorer les mots trop courts ou sans padding
            if len(match) < 16:
                continue
            try:
                # Ajouter padding si nécessaire
                padded = match + "=" * (-len(match) % 4)
                decoded_bytes = base64.b64decode(padded)
                decoded_str = decoded_bytes.decode("utf-8")
                # Vérifier que le résultat est lisible (pas binaire)
                if decoded_str.isprintable() and len(decoded_str) > 5:
                    text = text.replace(match, f"[BASE64_DECODED:{decoded_str}]")
                    found = True
            except Exception:
                pass  # Non-base64, ignorer
        return text, found

    def _extract_artifacts(self, text: str) -> Dict[str, List[str]]:
        """Extrait tous les artefacts suspects du texte normalisé."""
        return {
            "urls":       PATTERNS["urls"].findall(text),
            "emails":     PATTERNS["emails"].findall(text),
            "ips":        PATTERNS["ips"].findall(text),
            "api_keys":   PATTERNS["api_keys"].findall(text),
            "sys_paths":  PATTERNS["sys_paths"].findall(text),
            "shell_cmds": PATTERNS["shell_cmds"].findall(text),
        }
