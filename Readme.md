# Engine de traitement et d'analyse de flux de logs sécurisé

Projet final Python — ING3 — trinôme : Antonios, Malek, Tidiane.

Plateforme en ligne de commande qui **ingère, filtre, transforme et analyse** des journaux de logs
système/réseau, sans jamais charger les fichiers entiers en mémoire (générateurs `yield` / `yield from`).

---

## Installation

Python **3.12 ou plus** est nécessaire : les versions figées dans `requirements.txt`
n'existent pas pour Python 3.11 et avant. Le projet a été développé et testé avec **Python 3.14**.
Vérifiez votre version avec `python --version` ; si plusieurs versions sont installées sous Windows,
utilisez `py -3.14 -m venv venv` pour choisir la bonne.

**Windows (PowerShell)**

```powershell
py -3.14 -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> Si la création du venv échoue avec « Permission denied », désactivez d'abord l'ancien venv
> (`deactivate`), supprimez le dossier `venv`, puis recommencez.
>
> Le pipeline (`main.py`, `src/`) n'utilise que la bibliothèque standard.
> `requirements.txt` (généré avec `pip freeze`) contient les dépendances du rapport :
> `matplotlib` pour les graphiques et `ipykernel` pour exécuter le notebook dans le venv.

---

## Utilisation

```bash
python main.py                          # menu interactif sur data/sample_logs.log
python main.py data/attaque_logs.log    # menu interactif sur un autre fichier
python main.py -m 4                     # lance directement le module 4
python main.py -m all a.log b.log       # tout le pipeline sur plusieurs fichiers
python main.py -h                       # aide
```

Menu interactif :

```
 1. Module 1 - Ingestion & générateurs
 2. Module 2 - Pipeline filter / map / match-case
 3. Module 3 - Agrégation & détection de force brute
 4. Module 4 - Moteur de règles & audit
 5. Tout exécuter (modules 1 à 4)
 6. Changer de fichier(s) de logs
 0. Quitter
```

Le rapport d'audit du module 4 est écrit dans `reports/audit.json`.

### Format des logs

```
AAAA-MM-JJ HH:MM:SS NIVEAU IP UTILISATEUR message libre
2026-11-03 10:15:35 ERROR 10.0.0.50 user_john Échec d'authentification (mot de passe incorrect)
```

Une ligne qui ne respecte pas ce format est conservée comme log « corrompu » et signalée.

---

## Arborescence

```
Projet-Python/
├── main.py                 # point d'entrée : CLI (argparse) + menu interactif
├── rapport.ipynb           # rapport : démonstration et graphiques
├── requirements.txt        # dépendances (pip freeze)
├── Readme.md
├── .gitignore
├── data/
│   ├── sample_logs.log     # jeu de test principal
│   └── attaque_logs.log    # jeu de test avec une attaque par force brute
├── reports/                # généré à l'exécution (ignoré par Git)
│   └── audit.json
└── src/                    # package Python
    ├── __init__.py
    ├── ingestion.py        # Module 1
    ├── pipeline.py         # Module 2
    ├── aggregation.py      # Module 3
    ├── regles.py           # Module 4 - moteur de règles
    └── audit.py            # Module 4 - introspection
```

---

## Les modules

| Module | Fichier | Rôle | Notions Python |
|---|---|---|---|
| 1. Ingestion | `src/ingestion.py` | Lit les fichiers ligne par ligne et transforme chaque ligne en dictionnaire | `yield`, `yield from`, dictionnaires, tuple `(IP, port, protocole)` |
| 2. Pipeline | `src/pipeline.py` | Nettoie, normalise et route les logs selon leur format | `filter()`, `map()`, `lambda`, `match-case` |
| 3. Agrégation | `src/aggregation.py` | IP en erreur, comparaison avec la blacklist, compteurs, détection de force brute | `set`, `frozenset`, `\| & - ^`, `defaultdict`, `while`/`for` + `break`/`continue`/`else` |
| 4. Règles | `src/regles.py` | Applique un nombre variable de règles de sécurité à chaque log | `*args`, `**kwargs`, fonctions passées en argument |
| 4. Audit | `src/audit.py` | Exporte l'état des variables en mémoire dans un rapport JSON | `globals()`, `locals()` |

### Lien entre les modules 3 et 4

Le module 3 analyse l'ensemble des logs ; le module 4 réutilise ses résultats (transmis via `**kwargs`)
pour juger chaque log :

- `force_brute` → ajouté à la blacklist fixe (`construire_blacklist`) ;
- `ips_erreur` → `regle_succes_apres_echec` (connexion réussie après des échecs) ;
- `par_utilisateur` → `regle_utilisateur_hyperactif` (seuil réglable).

---

## Rapport

Ouvrir `rapport.ipynb` (VS Code ou Jupyter) avec le noyau du venv. Il présente chaque module,
une mesure de la mémoire (générateur vs liste sur 200 000 logs) et les graphiques des résultats.
