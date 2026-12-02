"""Module 4 - Introspection & audit du contexte d'exécution.

On inspecte les variables chargées en mémoire grâce à globals() et locals(),
puis on exporte un rapport (JSON) pour l'audit et le débogage.

Attention : locals() appelé DANS une fonction renvoie les variables de cette
fonction. Pour auditer la portée de l'appelant, il faut donc lui passer
son propre locals() : audit_contexte(locals()).
"""

import json
import sys
import types
from datetime import datetime
from pathlib import Path
from typing import Any


def decrire_variable(valeur: Any) -> dict[str, Any]:
    """Décrit une variable : type, taille mémoire, aperçu court."""
    apercu = repr(valeur)
    if len(apercu) > 80:
        apercu = apercu[:77] + "..."

    description: dict[str, Any] = {
        "type": type(valeur).__name__,
        "taille_octets": sys.getsizeof(valeur),
        "apercu": apercu,
    }
    if hasattr(valeur, "__len__") and not isinstance(valeur, (str, bytes)):
        try:
            description["longueur"] = len(valeur)
        except TypeError:
            pass
    return description


def filtrer_portee(portee: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Garde les variables "utiles" : on ignore les noms privés (_x, __dunder__,
    variables internes de Jupyter) et les modules importés."""
    resultat = {}
    for nom, valeur in portee.items():
        if nom.startswith("_") or nom in ("In", "Out"):
            continue
        if isinstance(valeur, types.ModuleType):
            continue
        resultat[nom] = decrire_variable(valeur)
    return resultat


def audit_contexte(portee_locale: dict[str, Any] | None = None,
                   portee_globale: dict[str, Any] | None = None) -> dict[str, Any]:
    """Construit le rapport d'audit des portées locale et globale.

    portee_locale  : le locals() de l'appelant (sinon : celui de cette fonction)
    portee_globale : le globals() de l'appelant (sinon : celui de ce module)
    """
    if portee_locale is None:
        portee_locale = locals()
    if portee_globale is None:
        portee_globale = globals()

    globales = filtrer_portee(portee_globale)
    locales = filtrer_portee(portee_locale)

    # séparation fonctions / données dans la portée globale
    fonctions = sorted(n for n, d in globales.items() if d["type"] == "function")

    return {
        "date": datetime.now().isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "nb_globales": len(globales),
        "nb_locales": len(locales),
        "fonctions_globales": fonctions,
        "globales": globales,
        "locales": locales,
    }


def exporter_rapport_audit(rapport: dict[str, Any],
                           chemin: str = "reports/audit.json") -> Path:
    """Écrit le rapport d'audit au format JSON et renvoie son chemin."""
    fichier = Path(chemin)
    try:
        fichier.parent.mkdir(parents=True, exist_ok=True)
        with fichier.open("w", encoding="utf-8") as f:
            json.dump(rapport, f, ensure_ascii=False, indent=2)
    except OSError as erreur:
        raise RuntimeError(f"Impossible d'écrire le rapport d'audit : {erreur}") from erreur
    return fichier
