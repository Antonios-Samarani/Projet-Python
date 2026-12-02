from src.ingestion import module_1
from src.aggregation import module3
import src.ingestion as i
filepaths = ["exemple.txt"]

print(list(module_1(filepaths)))

from src.ingestion import module_1  # Code du Module 1
from src.pipeline import (
    nettoyer_flux,
    filtrer_par_severite,
    normaliser_flux,
    analyser_et_router_log
)

LOG_FILE = "exemple.txt"

print(" Début du test du Module 2")

flux_ingere = module_1([LOG_FILE])

flux_propre = nettoyer_flux(flux_ingere)

flux_normalise = normaliser_flux(flux_propre)

count = 0
for log in flux_normalise:
    count += 1
    print(f"\n--- Log #{count} ---")
    print("Dictionnaire normalisé :", log)
    
    analyse = analyser_et_router_log(log)
    print("Résultat match-case     :", analyse)

print(f"\n Test terminé ! Total de logs valides traités : {count}")

# test du module 3
fichiers = ["data/sample_logs.log"]
resultat = module3(normaliser_flux(nettoyer_flux(module_1(fichiers))))
print("IP en erreur           :", resultat["ips_erreur"])
print("Logs par niveau        :", resultat["par_niveau"])
print("Logs par utilisateur   :", resultat["par_utilisateur"])
print("Blacklistées ET actives:", resultat["blacklist"]["intersection"])
print("Blacklistées inactives :", resultat["blacklist"]["blacklist_seulement"])
print("Force brute            :", resultat["force_brute"])
print("Sans attaque           :", resultat["sans_attaque"])

# test du module 4
from src.aggregation import BLACKLIST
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


def demo_module4(fichiers_logs, resultat_m3):
    """Démo du module 4 dans une fonction : locals() != globals() ici.

    resultat_m3 : le dictionnaire renvoyé par module3(), dont on réutilise
    les connaissances (force brute, IP en erreur, activité par utilisateur).
    """
    print("\n Début du test du Module 4")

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
        seuil_activite=4,
        niveaux_graves=("CRITICAL",),
        mots_suspects=("non autorisé", "suspect"),
    )

    for regle in regles:
        liste = alertes.get(regle.__name__, [])
        print(f"\n[{regle.__name__}] {len(liste)} alerte(s)")
        for alerte in liste:
            print("   -", alerte)
    if "erreurs_regles" in alertes:
        print("\n[erreurs_regles]", alertes["erreurs_regles"])

    # 3) Audit des variables chargées en mémoire (globals() / locals())
    rapport = audit_contexte(locals(), globals())
    chemin = exporter_rapport_audit(rapport)
    print(f"\nAudit : {rapport['nb_globales']} globales, {rapport['nb_locales']} locales "
          f"({', '.join(rapport['locales'])})")
    print(f"Rapport d'audit exporté dans {chemin}")
    return alertes


demo_module4(fichiers, resultat)
