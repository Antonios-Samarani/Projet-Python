"""Point d'entrée du projet : CLI + menu pour lancer chaque module du pipeline.

Exemples :
    python main.py                          # menu interactif sur data/sample_logs.log
    python main.py data/attaque_logs.log    # menu interactif sur un autre fichier
    python main.py -m 4                     # lance directement le module 4
    python main.py -m all a.log b.log       # tout le pipeline sur plusieurs fichiers
"""

import argparse
from collections import defaultdict
from pathlib import Path

from src.ingestion import module_1
from src.pipeline import (
    nettoyer_flux,
    filtrer_par_severite,
    normaliser_flux,
    analyser_et_router_log,
)
from src.aggregation import BLACKLIST, module3
from src.regles import (
    apply_security_rules,
    construire_blacklist,
    regle_ip_blacklistee,
    regle_succes_apres_echec,
    regle_utilisateur_hyperactif,
    regle_niveau_grave,
    regle_mot_suspect,
    regle_log_corrompu,
)
from src.audit import audit_contexte, exporter_rapport_audit

FICHIER_PAR_DEFAUT = "data/sample_logs.log"
APERCU = 10  # nombre de lignes affichées en exemple (les fichiers peuvent être très longs)


def titre(texte: str) -> None:
    """Affiche un titre de section."""
    print("\n" + "=" * 60)
    print(f" {texte}")
    print("=" * 60)


# --------------------------------------------------------------------------
# Module 1 : ingestion
# --------------------------------------------------------------------------

def demo_module1(fichiers_logs: list[str]) -> None:
    """Affiche les dictionnaires produits par le générateur du module 1."""
    titre("MODULE 1 - Ingestion & générateurs")
    count = 0
    corrompues = 0
    for log in module_1(fichiers_logs):  # générateur : une ligne à la fois
        count += 1
        if log.get("type") == "malformed":
            corrompues += 1
        if count <= APERCU:
            print(f"#{count:<4}", log)
    if count > APERCU:
        print(f"... ({count - APERCU} autres lignes non affichées)")
    print(f"\n{count} ligne(s) lue(s) avec yield / yield from, dont {corrompues} corrompue(s)")


# --------------------------------------------------------------------------
# Module 2 : pipeline fonctionnel
# --------------------------------------------------------------------------

def demo_module2(fichiers_logs: list[str]) -> None:
    """Chaîne filter -> map -> match-case sur le flux de logs."""
    titre("MODULE 2 - Pipeline filter / map / match-case")

    flux_normalise = module2(fichiers_logs)  # filter + lambda, puis map

    count = 0
    par_categorie: defaultdict[str, int] = defaultdict(int)
    for log in flux_normalise:
        count += 1
        analyse = analyser_et_router_log(log)
        par_categorie[analyse.split("]")[0] + "]"] += 1
        if count <= APERCU:
            print(f"\n--- Log #{count} ---")
            print("Dictionnaire normalisé :", log)
            print("Résultat match-case     :", analyse)
    if count > APERCU:
        print(f"\n... ({count - APERCU} autres logs non affichés)")

    print(f"\n Total de logs valides traités : {count}")
    print(" Routage match-case :", dict(par_categorie))

    # Filtrage par sévérité (filter + lambda avec un prédicat paramétré)
    graves = list(filtrer_par_severite(nettoyer_flux(module_1(fichiers_logs))))
    print(f" Dont ERROR / CRITICAL : {len(graves)}")

    # match-case sur les autres formats : tuple de connexion et chaîne brute
    print("\nRoutage d'autres formats :")
    print(" ", analyser_et_router_log(("10.0.0.1", 22, "SSH")))
    print(" ", analyser_et_router_log("ligne de texte brute"))


# --------------------------------------------------------------------------
# Module 3 : agrégation
# --------------------------------------------------------------------------

def module2(fichiers_logs: list[str]):
    """Pipeline complet des modules 1 + 2 : flux de logs nettoyés et normalisés."""
    return normaliser_flux(nettoyer_flux(module_1(fichiers_logs)))


def calculer_module3(fichiers_logs: list[str]) -> dict:
    """Lance le module 3 sur les logs nettoyés et normalisés par le module 2."""
    return module3(module2(fichiers_logs))


def demo_module3(fichiers_logs: list[str]) -> dict:
    """Affiche les résultats d'agrégation du module 3 et les renvoie."""
    titre("MODULE 3 - Agrégation (set, defaultdict, force brute)")
    resultat = calculer_module3(fichiers_logs)
    top_utilisateurs = sorted(resultat["par_utilisateur"].items(),
                              key=lambda kv: kv[1], reverse=True)[:5]
    print("IP en erreur            :", sorted(resultat["ips_erreur"]))
    print("Logs par niveau         :", resultat["par_niveau"])
    print("Utilisateurs les + actifs:", top_utilisateurs,
          f"(sur {len(resultat['par_utilisateur'])})")
    print("Blacklistées ET actives :", sorted(resultat["blacklist"]["intersection"]))
    print("Blacklistées inactives  :", sorted(resultat["blacklist"]["blacklist_seulement"]))
    print("Force brute             :", resultat["force_brute"])
    print("Sans attaque            :", len(resultat["sans_attaque"]), "IP")
    return resultat


# --------------------------------------------------------------------------
# Module 4 : moteur de règles + audit
# --------------------------------------------------------------------------

def demo_module4(fichiers_logs: list[str], resultat_m3: dict | None = None) -> dict:
    """Démo du module 4 dans une fonction : locals() != globals() ici.

    resultat_m3 : le dictionnaire renvoyé par module3(), dont on réutilise
    les connaissances (force brute, IP en erreur, activité par utilisateur).
    S'il n'est pas fourni, on lance le module 3 d'abord.
    """
    titre("MODULE 4 - Moteur de règles & introspection")

    if resultat_m3 is None:
        print("(Le module 4 a besoin du module 3 : calcul en cours...)")
        resultat_m3 = calculer_module3(fichiers_logs)

    # 1) Ce que le module 4 récupère du module 3
    blacklist = construire_blacklist(resultat_m3)
    print("Blacklist fixe          :", set(BLACKLIST))
    print("+ force brute (module 3):", resultat_m3["force_brute"])
    print("= blacklist dynamique   :", set(blacklist))
    ajoutees = set(blacklist - BLACKLIST) or "aucune (déjà blacklistées)"
    print("IP ajoutées grâce au module 3 :", ajoutees)

    # 2) Les règles sont passées comme des objets (*args),
    #    les connaissances du module 3 et les réglages via **kwargs
    regles = (
        regle_ip_blacklistee,
        regle_succes_apres_echec,
        regle_utilisateur_hyperactif,
        regle_niveau_grave,
        regle_mot_suspect,
        regle_log_corrompu,
    )
    alertes = apply_security_rules(
        *regles,
        logs=module_1(fichiers_logs),  # nouveau générateur : celui du module 3 est épuisé
        blacklist=blacklist,                             # <- module 3 (force_brute)
        ips_erreur=resultat_m3["ips_erreur"],            # <- module 3
        par_utilisateur=resultat_m3["par_utilisateur"],  # <- module 3
        seuil_activite=60,
        niveaux_graves=("CRITICAL",),
        mots_suspects=("non autorisé", "suspect", "injection", "root", "usb",
                       "export massif", "journaux d'audit"),
    )

    for regle in regles:
        liste = alertes.get(regle.__name__, [])
        print(f"\n[{regle.__name__}] {len(liste)} alerte(s)")
        for alerte in liste[:APERCU]:
            print("   -", alerte)
        if len(liste) > APERCU:
            print(f"   ... et {len(liste) - APERCU} autre(s)")
    if "erreurs_regles" in alertes:
        print("\n[erreurs_regles]", alertes["erreurs_regles"])

    # 3) Audit des variables chargées en mémoire (globals() / locals())
    rapport = audit_contexte(locals(), globals())
    chemin = exporter_rapport_audit(rapport)
    print(f"\nAudit : {rapport['nb_globales']} globales, {rapport['nb_locales']} locales "
          f"({', '.join(rapport['locales'])})")
    print(f"Rapport d'audit exporté dans {chemin}")
    return alertes


# --------------------------------------------------------------------------
# Menu
# --------------------------------------------------------------------------

def tout_executer(fichiers_logs: list[str]) -> None:
    """Lance les 4 modules à la suite, le module 3 alimentant le module 4."""
    demo_module1(fichiers_logs)
    demo_module2(fichiers_logs)
    resultat = demo_module3(fichiers_logs)
    demo_module4(fichiers_logs, resultat)


def choisir_fichiers(fichiers_actuels: list[str]) -> list[str]:
    """Demande un ou plusieurs fichiers de logs (séparés par des virgules)."""
    saisie = input("Chemin(s) du/des fichier(s), séparés par des virgules : ").strip()
    if not saisie:
        return fichiers_actuels

    chemins = [c.strip() for c in saisie.split(",") if c.strip()]
    manquants = [c for c in chemins if not Path(c).is_file()]
    if manquants:
        print("Fichier(s) introuvable(s) :", ", ".join(manquants))
        return fichiers_actuels
    return chemins


def afficher_menu(fichiers_logs: list[str]) -> None:
    """Affiche les choix du menu."""
    print("\n" + "-" * 60)
    print(" ENGINE D'ANALYSE DE LOGS - MENU")
    print(f" Fichier(s) analysé(s) : {', '.join(fichiers_logs)}")
    print("-" * 60)
    print(" 1. Module 1 - Ingestion & générateurs")
    print(" 2. Module 2 - Pipeline filter / map / match-case")
    print(" 3. Module 3 - Agrégation & détection de force brute")
    print(" 4. Module 4 - Moteur de règles & audit")
    print(" 5. Tout exécuter (modules 1 à 4)")
    print(" 6. Changer de fichier(s) de logs")
    print(" 0. Quitter")


def lancer_module(module: str, fichiers_logs: list[str]) -> None:
    """Lance un module choisi en ligne de commande (sans passer par le menu)."""
    match module:
        case "1":
            demo_module1(fichiers_logs)
        case "2":
            demo_module2(fichiers_logs)
        case "3":
            demo_module3(fichiers_logs)
        case "4":
            demo_module4(fichiers_logs)
        case "all":
            tout_executer(fichiers_logs)


def lire_arguments() -> argparse.Namespace:
    """Analyse les arguments de la ligne de commande."""
    parser = argparse.ArgumentParser(
        description="Engine de traitement et d'analyse de flux de logs sécurisé.",
    )
    parser.add_argument(
        "fichiers",
        nargs="*",
        default=[FICHIER_PAR_DEFAUT],
        help=f"fichier(s) de logs à analyser (défaut : {FICHIER_PAR_DEFAUT})",
    )
    parser.add_argument(
        "-m", "--module",
        choices=["1", "2", "3", "4", "all"],
        help="lance directement un module (ou 'all') au lieu d'ouvrir le menu",
    )
    args = parser.parse_args()

    manquants = [f for f in args.fichiers if not Path(f).is_file()]
    if manquants:
        parser.error(f"fichier(s) introuvable(s) : {', '.join(manquants)}")
    return args


def menu_interactif(fichiers_logs: list[str]) -> None:
    """Boucle du menu : on choisit un module jusqu'à taper 0."""
    while True:
        afficher_menu(fichiers_logs)
        try:
            choix = input("\nVotre choix : ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nAu revoir !")
            break

        try:
            match choix:
                case "1" | "2" | "3" | "4":
                    lancer_module(choix, fichiers_logs)
                case "5":
                    lancer_module("all", fichiers_logs)
                case "6":
                    fichiers_logs = choisir_fichiers(fichiers_logs)
                case "0" | "q":
                    print("Au revoir !")
                    break
                case _:
                    print("Choix invalide, tapez un nombre entre 0 et 6.")
        except FileNotFoundError as erreur:
            print(f"Erreur : fichier introuvable ({erreur.filename})")
        except Exception as erreur:  # le menu ne doit jamais planter
            print(f"Erreur pendant l'exécution : {erreur}")


def main() -> None:
    args = lire_arguments()
    if args.module:
        lancer_module(args.module, args.fichiers)
    else:
        menu_interactif(args.fichiers)


if __name__ == "__main__":
    main()
