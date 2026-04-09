#!/usr/bin/env python3
"""
🔥 Payload Loader - Charge tous les payloads depuis SQL-Injection-Payloads
Charge plus de 3000+ payloads organisés par catégorie
"""

import os
from pathlib import Path
from typing import Dict, List, Set, Optional
import random
from urllib.parse import quote, urlencode
import html

try:
    from logger import get_logger
    logger = get_logger()
except ImportError:
    logger = None


class PayloadLoader:
    """
    Charge et gère tous les payloads SQLi depuis le dossier courant.

    Catégories supportées:
    - Boolean-Based
    - Time-Based
    - Union-Based
    - Error-Based
    - Comment-Based
    - WAF Bypass
    - Stacked Queries
    - Stored Procedure
    - Second Order
    - DNS Exfiltration
    - OOB (Out-of-Band)
    - Hybrid
    """

    def __init__(self, payloads_dir: str = None):
        """
        Initialise le loader de payloads.

        Args:
            payloads_dir: Chemin vers le dossier contenant les payloads (défaut: dossier actuel)
        """
        if payloads_dir is None:
            # Chemin par défaut - utiliser le dossier actuel au lieu de SQL-Injection-Payloads
            current_dir = Path(__file__).parent
            payloads_dir = current_dir

        self.payloads_dir = Path(payloads_dir)
        self.payloads: Dict[str, List[str]] = {}
        self._load_all_payloads()

    def _load_all_payloads(self):
        """Charge tous les fichiers de payloads avec gestion d'erreurs robuste"""
        if not self.payloads_dir.exists():
            error_msg = f"⚠️  Dossier de payloads non trouvé: {self.payloads_dir}"
            print(error_msg)
            if logger:
                logger.error(error_msg)
            return

        # Mapping des fichiers vers les catégories
        payload_files = {
            'boolean': 'Boolean_Based_SQLi_Payloads.txt',
            'time': 'Time_Based_SQLi_Payloads.txt',
            'union': 'Union_Based_SQLi_Payloads.txt',
            'error': 'Error_Based_SQLi_Payloads.txt',
            'comment': 'Comment_Based_SQLi_Payloads.txt',
            'waf_bypass': 'WAF_Bypass_SQLi_Payloads.txt',
            'stacked': 'Stacked_Queries_SQLi_Payloads.txt',
            'stored_proc': 'Stored_Procedure_SQLi_Payloads.txt',
            'second_order': 'Second_Order_SQLi_Payloads.txt',
            'dns': 'DNS_Exfiltration_SQLi_Payloads.txt',
            'oob': 'OOB_SQLi_Payloads.txt',
            'hybrid': 'Hybrid_SQLi_Payloads.txt',
        }

        # Charger chaque fichier avec fallback
        for category, filename in payload_files.items():
            filepath = self.payloads_dir / filename
            if filepath.exists():
                try:
                    payloads = self._load_payload_file(filepath)
                    self.payloads[category] = payloads
                    status = f"✅ Chargé {len(payloads)} payloads '{category}'"
                    print(status)
                    if logger:
                        logger.debug(status)
                except Exception as e:
                    error_msg = f"❌ Erreur lors du chargement de {filename}: {e}"
                    print(error_msg)
                    if logger:
                        logger.error(error_msg)
                    self.payloads[category] = []
            else:
                warning_msg = f"⚠️  Fichier non trouvé: {filename}"
                print(warning_msg)
                if logger:
                    logger.warning(warning_msg)
                self.payloads[category] = []

    def _load_payload_file(self, filepath: Path) -> List[str]:
        """
        Charge un fichier de payloads avec gestion d'erreurs robuste.

        Args:
            filepath: Chemin vers le fichier

        Returns:
            Liste des payloads (sans doublons et lignes vides)
        """
        payloads = []

        try:
            # Essayer d'abord UTF-8, puis latin-1 en fallback
            encodings = ['utf-8', 'latin-1', 'cp1252']
            content = None

            for encoding in encodings:
                try:
                    with open(filepath, 'r', encoding=encoding, errors='ignore') as f:
                        content = f.read()
                    break
                except (UnicodeDecodeError, UnicodeError):
                    continue

            if content is None:
                raise IOError(f"Impossible de lire le fichier: {filepath}")

            # Parser les lignes
            for line in content.split('\n'):
                line = line.strip()
                # Ignorer les lignes vides et commentaires
                if line and not line.startswith('#') and not line.startswith('//'):
                    payloads.append(line)

        except FileNotFoundError:
            error_msg = f"Fichier non trouvé: {filepath}"
            if logger:
                logger.error(error_msg)
            raise
        except Exception as e:
            error_msg = f"Erreur lors du chargement de {filepath}: {e}"
            if logger:
                logger.error(error_msg)
            raise

        # Supprimer les doublons tout en gardant l'ordre
        seen = set()
        unique_payloads = []
        for p in payloads:
            if p not in seen:
                seen.add(p)
                unique_payloads.append(p)

        return unique_payloads

    def get_payloads(self, category: str) -> List[str]:
        """
        Récupère les payloads d'une catégorie spécifique.

        Args:
            category: Catégorie (boolean, time, union, error, etc.)

        Returns:
            Liste des payloads de cette catégorie
        """
        return self.payloads.get(category, [])

    def get_all_payloads(self) -> List[str]:
        """
        Récupère TOUS les payloads de toutes les catégories.

        Returns:
            Liste de tous les payloads (sans doublons)
        """
        all_payloads = []
        seen = set()

        for category_payloads in self.payloads.values():
            for payload in category_payloads:
                if payload not in seen:
                    seen.add(payload)
                    all_payloads.append(payload)

        return all_payloads

    def get_random_payloads(self, category: str = None, count: int = 10) -> List[str]:
        """
        Récupère des payloads aléatoires.

        Args:
            category: Catégorie (None = toutes)
            count: Nombre de payloads à récupérer

        Returns:
            Liste de payloads aléatoires
        """
        if category:
            payloads = self.get_payloads(category)
        else:
            payloads = self.get_all_payloads()

        if not payloads:
            return []

        return random.sample(payloads, min(count, len(payloads)))

    def get_stats(self) -> Dict[str, int]:
        """
        Obtient les statistiques sur les payloads chargés.

        Returns:
            Dictionnaire avec le nombre de payloads par catégorie
        """
        stats = {}
        for category, payloads in self.payloads.items():
            stats[category] = len(payloads)
        stats['total'] = len(self.get_all_payloads())
        return stats

    def search_payloads(self, keyword: str, case_sensitive: bool = False) -> List[tuple]:
        """
        Recherche des payloads contenant un mot-clé.

        Args:
            keyword: Mot-clé à rechercher
            case_sensitive: Sensibilité à la casse

        Returns:
            Liste de tuples (catégorie, payload)
        """
        results = []

        if not case_sensitive:
            keyword = keyword.lower()

        for category, payloads in self.payloads.items():
            for payload in payloads:
                search_in = payload if case_sensitive else payload.lower()
                if keyword in search_in:
                    results.append((category, payload))

        return results

    def get_payloads_by_technique(self, technique: str) -> List[str]:
        """
        Récupère les payloads adaptés à une technique spécifique.

        Args:
            technique: Technique (error_based, boolean_based, time_based, union_based)

        Returns:
            Liste des payloads
        """
        technique_mapping = {
            'error_based': ['error'],
            'boolean_based': ['boolean'],
            'time_based': ['time'],
            'union_based': ['union'],
            'blind': ['boolean', 'time'],
            'evasion': ['waf_bypass', 'comment'],
        }

        categories = technique_mapping.get(technique, [])
        payloads = []

        for category in categories:
            payloads.extend(self.get_payloads(category))

        return payloads

    def export_category(self, category: str, output_file: str):
        """
        Exporte une catégorie vers un fichier.

        Args:
            category: Catégorie à exporter
            output_file: Fichier de sortie
        """
        payloads = self.get_payloads(category)

        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                for payload in payloads:
                    f.write(payload + '\n')
            print(f"✅ {len(payloads)} payloads exportés vers {output_file}")
        except Exception as e:
            print(f"❌ Erreur lors de l'export: {e}")

    def merge_categories(self, categories: List[str], output_file: str = None) -> List[str]:
        """
        Fusionne plusieurs catégories.

        Args:
            categories: Liste des catégories à fusionner
            output_file: Fichier de sortie optionnel

        Returns:
            Liste des payloads fusionnés (sans doublons)
        """
        merged = []
        seen = set()

        for category in categories:
            for payload in self.get_payloads(category):
                if payload not in seen:
                    seen.add(payload)
                    merged.append(payload)

        if output_file:
            try:
                with open(output_file, 'w', encoding='utf-8') as f:
                    for payload in merged:
                        f.write(payload + '\n')
                print(f"✅ {len(merged)} payloads fusionnés vers {output_file}")
            except Exception as e:
                print(f"❌ Erreur lors de la fusion: {e}")

        return merged

    def filter_payloads(self, category: str, filter_func) -> List[str]:
        """
        Filtre les payloads avec une fonction personnalisée.

        Args:
            category: Catégorie à filtrer
            filter_func: Fonction qui prend un payload et retourne True/False

        Returns:
            Liste des payloads filtrés
        """
        payloads = self.get_payloads(category)
        return [p for p in payloads if filter_func(p)]

    def get_payloads_for_backend(self, backend: str) -> List[str]:
        """
        Récupère les payloads adaptés à un backend spécifique.

        Args:
            backend: Backend (mysql, postgresql, mssql, oracle, etc.)

        Returns:
            Liste des payloads adaptés
        """
        # Obtenir tous les payloads
        all_payloads = self.get_all_payloads()

        # Filtres par backend
        backend_keywords = {
            'mysql': ['mysql', 'concat', 'group_concat', 'sleep(', 'benchmark('],
            'postgresql': ['pg_', 'pg_sleep', 'pg_user', '::text', '::int'],
            'mssql': ['@@version', 'waitfor delay', 'sys.', 'sysobjects'],
            'oracle': ['dual', 'rownum', 'dbms_', 'utl_'],
            'sqlite': ['sqlite_', 'load_extension'],
        }

        keywords = backend_keywords.get(backend.lower(), [])

        if not keywords:
            return all_payloads

        # Filtrer les payloads qui contiennent les mots-clés
        filtered = []
        for payload in all_payloads:
            payload_lower = payload.lower()
            if any(keyword in payload_lower for keyword in keywords):
                filtered.append(payload)

        # Si aucun payload spécifique, retourner les payloads génériques
        if not filtered:
            # Retourner boolean et error qui marchent partout
            filtered = self.get_payloads('boolean') + self.get_payloads('error')

        return filtered

    # ========================================================================
    # ENCODAGE ET TRANSFORMATION DE PAYLOADS
    # ========================================================================
    def encode_payload(self, payload: str, encoding: str = 'url') -> str:
        """
        Encode un payload selon la technique spécifiée.

        Args:
            payload: Le payload à encoder
            encoding: Type d'encodage ('url', 'html', 'base64', 'hex', 'unicode', 'double_url')

        Returns:
            Payload encodé
        """
        import base64

        encoders = {
            'url': lambda p: quote(p, safe=''),
            'html': lambda p: html.escape(p),
            'base64': lambda p: base64.b64encode(p.encode()).decode(),
            'hex': lambda p: '0x' + p.encode().hex(),
            'unicode': lambda p: ''.join(f'\\u{ord(c):04x}' for c in p),
            'double_url': lambda p: quote(quote(p, safe=''), safe=''),
        }

        encoder = encoders.get(encoding.lower(), lambda p: p)
        try:
            return encoder(payload)
        except Exception as e:
            if logger:
                logger.warning(f"Erreur encodage {encoding}: {e}")
            return payload

    def encode_payloads_batch(self, payloads: List[str], encoding: str = 'url') -> List[str]:
        """
        Encode une liste de payloads.

        Args:
            payloads: Liste des payloads
            encoding: Type d'encodage

        Returns:
            Liste des payloads encodés
        """
        return [self.encode_payload(p, encoding) for p in payloads]

    def get_encoding_variants(self, payload: str) -> Dict[str, str]:
        """
        Génère toutes les variantes encodées d'un payload.

        Args:
            payload: Payload original

        Returns:
            Dict avec toutes les variantes
        """
        encodings = ['url', 'html', 'base64', 'hex', 'unicode', 'double_url']
        return {
            enc: self.encode_payload(payload, enc)
            for enc in encodings
        }


# =============================================================================
# FONCTIONS UTILITAIRES
# =============================================================================

def print_stats():
    """Affiche les statistiques des payloads chargés"""
    loader = PayloadLoader()
    stats = loader.get_stats()

    print("\n" + "="*70)
    print("STATISTIQUES DES PAYLOADS")
    print("="*70)

    for category, count in sorted(stats.items()):
        if category != 'total':
            print(f"   {category:20} : {count:4} payloads")

    print("-"*70)
    print(f"   {'TOTAL':20} : {stats['total']:4} payloads uniques")
    print("="*70 + "\n")


def demo_usage():
    """Démonstration d'utilisation du loader"""
    print("\n" + "="*70)
    print("   DEMONSTRATION DU PAYLOAD LOADER")
    print("="*70 + "\n")

    # Créer le loader
    loader = PayloadLoader()

    # Afficher les stats
    print_stats()

    # Exemples d'utilisation
    print("[1] Obtenir 5 payloads boolean aleatoires:")
    print("-"*70)
    for p in loader.get_random_payloads('boolean', 5):
        print(f"   {p}")

    print("\n[2] Rechercher des payloads UNION:")
    print("-"*70)
    results = loader.search_payloads('UNION', case_sensitive=False)
    for cat, payload in results[:5]:
        print(f"   [{cat}] {payload}")

    print("\n[3] Payloads pour MySQL:")
    print("-"*70)
    mysql_payloads = loader.get_payloads_for_backend('mysql')
    for p in mysql_payloads[:5]:
        print(f"   {p}")

    print("\n[4] Payloads WAF Bypass:")
    print("-"*70)
    waf_payloads = loader.get_payloads('waf_bypass')
    for p in waf_payloads[:5]:
        print(f"   {p}")

    print("\n" + "="*70 + "\n")


if __name__ == '__main__':
    demo_usage()

