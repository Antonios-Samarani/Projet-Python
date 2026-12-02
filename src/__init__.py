"""Package de l'engine de traitement et d'analyse de flux de logs sécurisé.

Modules :
    ingestion   - Module 1 : générateurs (yield / yield from) et parsing des logs
    pipeline    - Module 2 : filter, map, lambda et match-case
    aggregation - Module 3 : set / frozenset, defaultdict, détection de force brute
    regles      - Module 4 : moteur de règles apply_security_rules(*args, **kwargs)
    audit       - Module 4 : introspection avec globals() / locals()
"""
