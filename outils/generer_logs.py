"""Génère data/sample_logs.log : une journée de logs réaliste avec des attaques cachées.

Lancement (depuis la racine du projet) : python outils/generer_logs.py

Le générateur est déterministe (graine fixe) : il produit toujours le même fichier.

Scénarios suspects inclus :
    1. 08:47  Force brute sur le compte user_admin depuis 185.220.101.47 (IP absente de la
              blacklist), qui finit par réussir, puis élévation de privilèges et vol de données.
    2. 10:15  Les 11 lignes d'origine du projet : force brute de 10.0.0.50 (blacklistée),
              user_bob qui se trompe une fois de mot de passe, ligne corrompue.
    3. 11:30  Password spraying depuis 203.0.113.12 : un essai sur chaque compte.
    4. 13:05  Injections SQL depuis 91.240.118.172.
    5. Toute la journée : 10.0.0.66 (blacklistée, user_bot) qui aspire l'API en continu.
    6. 16:00  Menace interne : user_marc fouille les dossiers RH puis exporte des fichiers.
    7. 17:40  Panne disque sur un serveur (CRITICAL légitime, sans attaque).
    8. Quelques lignes corrompues dispersées.
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(2026)

JOUR = datetime(2026, 11, 3)
SORTIE = Path(__file__).resolve().parent.parent / "data" / "sample_logs.log"

ECHEC = "Échec d'authentification (mot de passe incorrect)"

# --- employés : chacun a son poste fixe -------------------------------------
PRENOMS = ["admin", "alice", "bob", "claire", "david", "emma", "fatou", "gabriel", "hugo",
           "ines", "julien", "karim", "lea", "marc", "nina", "omar", "paul", "quentin",
           "rose", "sami", "theo", "ugo", "victor", "yasmine", "zoe"]
POSTES = {f"user_{p}": f"192.168.1.{100 + i}" for i, p in enumerate(PRENOMS)}
POSTES["user_john"] = "192.168.1.60"   # john a aussi un poste légitime
POSTES["user_guest"] = "192.168.1.15"  # comme dans les logs d'origine
POSTES["user_admin"] = "192.168.1.10"

ACTIONS_NORMALES = [
    ("INFO", "Consultation du tableau de bord"),
    ("INFO", "Ouverture du fichier projet_{n}.docx"),
    ("INFO", "Envoi d'un e-mail interne"),
    ("INFO", "Requête API GET /api/v1/commandes"),
    ("INFO", "Mise à jour du ticket #{n}"),
    ("INFO", "Téléchargement du fichier rapport_q3.pdf"),
    ("WARNING", "Session expirée, reconnexion demandée"),
    ("WARNING", "Quota de stockage personnel à 85 %"),
]
POIDS_ACTIONS = [20, 15, 15, 15, 10, 10, 2, 1]  # les avertissements restent rares

evenements: list[tuple[datetime, str]] = []


def ajouter(heure: datetime, niveau: str, ip: str, user: str, message: str) -> None:
    evenements.append((heure, f"{heure:%Y-%m-%d %H:%M:%S} {niveau} {ip} {user} {message}"))


def a(h: int, m: int, s: int = 0) -> datetime:
    return JOUR + timedelta(hours=h, minutes=m, seconds=s)


# --- 1. trafic normal des employés -----------------------------------------
for user, ip in POSTES.items():
    if user == "user_guest":
        continue
    debut = a(8, random.randint(0, 59), random.randint(0, 59))
    fin = a(18, random.randint(0, 50), random.randint(0, 59))
    ajouter(debut, "INFO", ip, user, "Connexion réussie")
    t = debut
    for _ in range(random.randint(26, 34)):
        t += timedelta(seconds=random.randint(300, 1100))
        if t >= fin:
            break
        niveau, msg = random.choices(ACTIONS_NORMALES, weights=POIDS_ACTIONS)[0]
        ajouter(t, niveau, ip, user, msg.format(n=random.randint(100, 999)))
    ajouter(fin, "INFO", ip, user, "Déconnexion")

# --- serveurs : sauvegardes et supervision ---------------------------------
for h in range(8, 19):
    ajouter(a(h, 0, 5), "INFO", "10.0.1.5", "svc_backup", "Sauvegarde incrémentale terminée")
    ajouter(a(h, 30, 0), "INFO", "10.0.1.6", "svc_monitor", "Contrôle de santé des services OK")

# --- 2. force brute réussie sur user_admin (IP hors blacklist) -------------
ATTAQUANT = "185.220.101.47"
t = a(8, 47, 0)
for _ in range(38):
    t += timedelta(seconds=random.randint(1, 3))
    ajouter(t, "ERROR", ATTAQUANT, "user_admin", ECHEC)
t += timedelta(seconds=2)
ajouter(t, "INFO", ATTAQUANT, "user_admin", "Connexion réussie")
for minutes, niveau, msg in [
    (1, "WARNING", "Accès suspect au fichier /etc/shadow"),
    (2, "CRITICAL", "Tentative d'élévation de privilèges root"),
    (4, "WARNING", "Création d'un compte administrateur 'support_tmp'"),
    (6, "CRITICAL", "Export massif de données : base clients (2.3 Go)"),
    (9, "WARNING", "Suppression des journaux d'audit demandée"),
    (10, "INFO", "Déconnexion"),
]:
    ajouter(t + timedelta(minutes=minutes), niveau, ATTAQUANT, "user_admin", msg)

# --- 3. les 11 lignes d'origine du projet ----------------------------------
ORIGINE = """\
2026-11-03 10:15:30 INFO 192.168.1.10 user_admin Connexion réussie
2026-11-03 10:15:35 ERROR 10.0.0.50 user_john Échec d'authentification (mot de passe incorrect)
2026-11-03 10:15:36 ERROR 10.0.0.50 user_john Échec d'authentification (mot de passe incorrect)
2026-11-03 10:15:37 ERROR 10.0.0.50 user_john Échec d'authentification (mot de passe incorrect)
2026-11-03 10:16:01 WARNING 192.168.1.15 user_guest Tentative d'accès non autorisé
ligne cassée
2026-11-03 10:16:05 ERROR 10.0.0.50 user_john Échec d'authentification (mot de passe incorrect)
2026-11-03 10:16:06 ERROR 10.0.0.50 user_john Échec d'authentification (mot de passe incorrect)
2026-11-03 10:17:00 INFO 192.168.1.10 user_admin Connexion réussie
2026-11-03 10:17:10 ERROR 192.168.1.20 user_bob Échec d'authentification (mot de passe incorrect)
2026-11-03 10:17:11 INFO 192.168.1.20 user_bob Connexion réussie"""
t = a(10, 15, 30)
for ligne in ORIGINE.splitlines():
    if ligne[:4] == "2026":
        t = datetime.strptime(ligne[:19], "%Y-%m-%d %H:%M:%S")
    evenements.append((t, ligne))

# --- 4. password spraying : un essai par compte ----------------------------
t = a(11, 30, 0)
for user in POSTES:
    t += timedelta(seconds=random.randint(2, 6))
    ajouter(t, "ERROR", "203.0.113.12", user, ECHEC)

# --- 5. injections SQL ------------------------------------------------------
t = a(13, 5, 0)
CHARGES_SQL = ["' OR '1'='1", "admin'--", "1; DROP TABLE users",
               "' UNION SELECT password FROM users--", "1' AND SLEEP(5)--",
               "'; EXEC xp_cmdshell('dir')--"]
for charge in CHARGES_SQL:
    t += timedelta(seconds=random.randint(3, 20))
    ajouter(t, "ERROR", "91.240.118.172", "anonymous",
            f"Requête suspecte : injection SQL détectée sur /login ({charge})")
ajouter(t + timedelta(seconds=30), "WARNING", "91.240.118.172", "anonymous",
        "Pare-feu : IP temporairement bloquée")

# --- 6. bot blacklisté qui aspire l'API toute la journée --------------------
t = a(8, 2, 0)
while t < a(18, 55):
    t += timedelta(seconds=random.randint(150, 300))
    page = random.randint(1, 400)
    ajouter(t, "INFO", "10.0.0.66", "user_bot", f"Requête API GET /api/v1/clients?page={page}")

# --- 7. menace interne : user_marc ------------------------------------------
ip_marc = POSTES["user_marc"]
t = a(16, 0, 0)
for dossier in ["/rh/salaires", "/rh/contrats", "/direction/budget_2027", "/rh/evaluations"]:
    t += timedelta(minutes=random.randint(2, 6))
    ajouter(t, "WARNING", ip_marc, "user_marc",
            f"Tentative d'accès non autorisé au dossier {dossier}")
for i in range(1, 6):
    t += timedelta(seconds=random.randint(20, 60))
    ajouter(t, "WARNING", ip_marc, "user_marc", f"Copie vers clé USB : archive_{i}.zip (450 Mo)")

# --- 8. panne disque (incident réel, pas une attaque) ------------------------
ajouter(a(17, 40, 12), "ERROR", "10.0.1.6", "svc_monitor", "Erreur de lecture sur /dev/sda1")
ajouter(a(17, 41, 3), "CRITICAL", "10.0.1.6", "svc_monitor",
        "Disque /dev/sda1 hors service, bascule sur le RAID")
ajouter(a(17, 55, 40), "INFO", "10.0.1.6", "svc_monitor", "Reconstruction du RAID terminée")

# --- 9. lignes corrompues (moins de 5 champs : le parseur les rejette) -------
CORROMPUES = [(9, 12, "2026-11-03 09:12"), (12, 3, "#### buffer_overflow ####"),
              (14, 48, "ERROR"), (15, 20, "2026-11-03 15:20:07 INFO"),
              (18, 1, "?? donnée_binaire ??")]
for h, m, ligne in CORROMPUES:
    evenements.append((a(h, m), ligne))

# --- écriture, dans l'ordre chronologique ------------------------------------
evenements.sort(key=lambda e: e[0])
SORTIE.write_text("\n".join(ligne for _, ligne in evenements) + "\n", encoding="utf-8")
print(f"{len(evenements)} lignes écrites dans {SORTIE}")
