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

def module2(FILEPATHS):
    return normaliser_flux(nettoyer_flux(module_1(FILEPATHS)))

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
from src.regles import (
    apply_security_rules,
    regle_ip_blacklistee,
    regle_niveau_grave,
    regle_mot_suspect,
    regle_log_corrompu,
)
from src.audit import audit_contexte, exporter_rapport_audit


def demo_module4(fichiers_logs):
    """Démo du module 4 dans une fonction : locals() != globals() ici."""
    print("\n Début du test du Module 4")

    # les règles sont passées comme des objets (*args), la config via **kwargs
    alertes = apply_security_rules(
        regle_ip_blacklistee,
        regle_niveau_grave,
        regle_mot_suspect,
        regle_log_corrompu,
        logs=module_1(fichiers_logs),  # générateur : une seule passe
        niveaux_graves=("ERROR", "CRITICAL"),
        mots_suspects=("non autorisé", "suspect"),
    )

    for nom_regle, liste in alertes.items():
        print(f"\n[{nom_regle}] {len(liste)} alerte(s)")
        for alerte in liste:
            print("   -", alerte)

    # audit des variables chargées en mémoire (globals() / locals())
    rapport = audit_contexte(locals(), globals())
    chemin = exporter_rapport_audit(rapport)
    print(f"\nAudit : {rapport['nb_globales']} globales, {rapport['nb_locales']} locales "
          f"({', '.join(rapport['locales'])})")
    print(f"Fonctions globales : "
          f"{rapport['fonctions_globales']}")
    print(f"Rapport d'audit exporté dans {chemin}")
    return alertes


demo_module4(fichiers)
