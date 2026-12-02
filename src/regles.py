"""Module 4 - Moteur de règles de sécurité modulaire.

Chaque règle est une fonction "objet de première classe" de la forme :

    regle(log: dict, **config) -> str | None

Elle reçoit UN log (dictionnaire produit par le module 1) et la configuration,
et renvoie un message d'alerte si la règle est déclenchée, sinon None.

Lien avec le module 3 :
    Le module 3 analyse l'ensemble des logs et en tire des connaissances
    (IP en force brute, IP en erreur, activité par utilisateur).
    Le module 4 réutilise ces connaissances, transmises via **config,
    pour juger chaque log un par un :
        - blacklist      = BLACKLIST | IP détectées en force brute
        - ips_erreur     -> regle_succes_apres_echec
        - par_utilisateur -> regle_utilisateur_hyperactif

apply_security_rules(*regles, **config) applique toutes les règles reçues
sur le flux de logs en UNE seule passe : le flux peut donc rester un
générateur (on ne charge jamais tous les logs en RAM).
"""

from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any

from .aggregation import BLACKLIST  # une seule blacklist pour tout le projet

Regle = Callable[..., str | None]

NIVEAUX_GRAVES_DEFAUT = ("CRITICAL",)
MOTS_SUSPECTS_DEFAUT = ("non autorisé", "suspect", "injection", "root")
SEUIL_ACTIVITE_DEFAUT = 10


def construire_blacklist(resultat_module3: dict[str, Any],
                         blacklist_fixe: frozenset[str] = BLACKLIST) -> frozenset[str]:
    """Blacklist dynamique : la blacklist fixe + les IP en force brute (module 3)."""
    return blacklist_fixe | frozenset(resultat_module3["force_brute"])


# --------------------------------------------------------------------------
# Règles qui réutilisent les résultats du module 3
# --------------------------------------------------------------------------

def regle_ip_blacklistee(log: dict, **config: Any) -> str | None:
    """Alerte si l'IP du log est dans la blacklist (fixe + force brute du module 3)."""
    blacklist = config.get("blacklist", BLACKLIST)
    ip = log.get("ip")
    if ip in blacklist:
        return f"IP blacklistée {ip} active (user={log.get('user_id')})"
    return None


def regle_succes_apres_echec(log: dict, **config: Any) -> str | None:
    """Alerte si une IP déjà vue en erreur (module 3) finit par se connecter.

    Une connexion réussie après des échecs peut signifier un mot de passe deviné.
    """
    ips_erreur = config.get("ips_erreur", set())
    message = (log.get("message") or "").lower()
    ip = log.get("ip")
    if "connexion réussie" in message and ip in ips_erreur:
        return (f"{log.get('timestamp')} : connexion réussie de {log.get('user_id')} "
                f"depuis {ip}, qui avait déjà généré des erreurs")
    return None


def regle_utilisateur_hyperactif(log: dict, **config: Any) -> str | None:
    """Alerte si l'utilisateur dépasse un seuil de logs (compteur du module 3)."""
    par_utilisateur = config.get("par_utilisateur", {})
    seuil = config.get("seuil_activite", SEUIL_ACTIVITE_DEFAUT)
    utilisateur = log.get("user_id")
    nb_logs = par_utilisateur.get(utilisateur, 0)
    if nb_logs > seuil:
        return f"Utilisateur {utilisateur} anormalement actif : {nb_logs} logs (seuil {seuil})"
    return None


# --------------------------------------------------------------------------
# Règles autonomes (n'ont besoin que du log lui-même)
# --------------------------------------------------------------------------

def regle_niveau_grave(log: dict, **config: Any) -> str | None:
    """Alerte si le niveau de sévérité est jugé grave."""
    niveaux = config.get("niveaux_graves", NIVEAUX_GRAVES_DEFAUT)
    niveau = log.get("severity")
    if niveau in niveaux:
        return f"{log.get('timestamp')} : {niveau} depuis {log.get('ip')} : {log.get('message')}"
    return None


def regle_mot_suspect(log: dict, **config: Any) -> str | None:
    """Alerte si le message contient un mot-clé suspect."""
    mots = config.get("mots_suspects", MOTS_SUSPECTS_DEFAUT)
    message = (log.get("message") or "").lower()
    for mot in mots:
        if mot.lower() in message:
            return f"{log.get('timestamp')} : mot suspect '{mot}' dans le log de {log.get('ip')}"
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
          (ex. blacklist=..., ips_erreur=..., par_utilisateur=..., seuil_activite=...)

    Une même alerte n'est enregistrée qu'une fois par règle (ex. une IP
    blacklistée est signalée une fois, pas à chacun de ses logs).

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
    deja_vues: defaultdict[str, set[str]] = defaultdict(set)  # anti-doublons
    total = 0

    for log in logs:
        for regle in regles:
            try:
                resultat = regle(log, **config)
            except Exception as erreur:  # une règle buggée ne bloque pas les autres
                alertes["erreurs_regles"].append(f"{regle.__name__} : {erreur}")
                continue

            if resultat is None or resultat in deja_vues[regle.__name__]:
                continue

            deja_vues[regle.__name__].add(resultat)
            alertes[regle.__name__].append(resultat)
            total += 1

        if stop_apres is not None and total >= stop_apres:
            break

    return dict(alertes)
