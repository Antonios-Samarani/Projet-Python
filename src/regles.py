"""Module 4 - Moteur de règles de sécurité modulaire.

Chaque règle est une fonction "objet de première classe" de la forme :

    regle(log: dict, **config) -> str | None

Elle reçoit UN log (dictionnaire produit par le module 1) et la configuration,
et renvoie un message d'alerte si la règle est déclenchée, sinon None.

apply_security_rules(*regles, **config) applique toutes les règles reçues
sur le flux de logs en UNE seule passe : le flux peut donc rester un
générateur (on ne charge jamais tous les logs en RAM).
"""

from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any

Regle = Callable[..., str | None]

# Valeurs par défaut utilisées si rien n'est passé dans **config
BLACKLIST_DEFAUT = frozenset({"10.0.0.66", "10.0.0.99", "10.0.0.50"})
NIVEAUX_GRAVES_DEFAUT = ("CRITICAL",)
MOTS_SUSPECTS_DEFAUT = ("non autorisé", "suspect", "injection", "root")


# --------------------------------------------------------------------------
# Règles de sécurité (chacune lit dans **config uniquement ce dont elle a besoin)
# --------------------------------------------------------------------------

def regle_ip_blacklistee(log: dict, **config: Any) -> str | None:
    """Alerte si l'IP du log fait partie de la blacklist."""
    blacklist = config.get("blacklist", BLACKLIST_DEFAUT)
    ip = log.get("ip")
    if ip in blacklist:
        return f"IP blacklistée {ip} active (user={log.get('user_id')})"
    return None


def regle_niveau_grave(log: dict, **config: Any) -> str | None:
    """Alerte si le niveau de sévérité est jugé grave."""
    niveaux = config.get("niveaux_graves", NIVEAUX_GRAVES_DEFAUT)
    niveau = log.get("severity")
    if niveau in niveaux:
        return f"Niveau {niveau} depuis {log.get('ip')} : {log.get('message')}"
    return None


def regle_mot_suspect(log: dict, **config: Any) -> str | None:
    """Alerte si le message contient un mot-clé suspect."""
    mots = config.get("mots_suspects", MOTS_SUSPECTS_DEFAUT)
    message = (log.get("message") or "").lower()
    for mot in mots:
        if mot.lower() in message:
            return f"Mot suspect '{mot}' dans le log de {log.get('ip')}"
    return None


def regle_log_corrompu(log: dict, **config: Any) -> str | None:
    """Alerte sur les lignes que le parseur n'a pas su lire."""
    if log.get("type") == "malformed":
        return f"Ligne corrompue : {log.get('raw')!r}"
    return None


# --------------------------------------------------------------------------
# Fonction maître
# --------------------------------------------------------------------------

def apply_security_rules(*regles: Regle, **config: Any) -> dict[str, list[str]]:
    """Applique un nombre variable de règles sur un flux de logs.

    *regles  : les fonctions de sécurité à appliquer (passées comme objets).
    **config : paramètres dynamiques. Clés reconnues :
        - logs (obligatoire) : itérable / générateur de dictionnaires de logs
        - stop_apres (int)   : arrête l'analyse après N alertes au total
        - toutes les autres clés sont transmises telles quelles à chaque règle
          (ex. blacklist=..., niveaux_graves=..., mots_suspects=...)

    Renvoie un dictionnaire {nom_de_la_regle: [alertes]}.
    """
    if not regles:
        raise ValueError("Il faut passer au moins une règle de sécurité.")

    for regle in regles:
        if not callable(regle):
            raise TypeError(f"{regle!r} n'est pas une fonction (règle invalide).")

    try:
        logs: Iterable[dict] = config.pop("logs")
    except KeyError:
        raise ValueError("Le paramètre logs=... est obligatoire.") from None

    stop_apres: int | None = config.pop("stop_apres", None)

    alertes: defaultdict[str, list[str]] = defaultdict(list)
    total = 0

    for log in logs:
        for regle in regles:
            try:
                resultat = regle(log, **config)
            except Exception as erreur:  # une règle buggée ne bloque pas les autres
                alertes["erreurs_regles"].append(f"{regle.__name__} : {erreur}")
                continue

            if resultat is not None:
                alertes[regle.__name__].append(resultat)
                total += 1

        if stop_apres is not None and total >= stop_apres:
            break

    return dict(alertes)
