import json
import sys


def normaliser_rapport(rapport):
    """Convertit un rapport Trivy (config), déjà chargé en dict, en liste d'alertes simples."""
    alertes = []
    for resultat in rapport.get("Results") or []:
        cible = resultat.get("Target")
        for m in resultat.get("Misconfigurations") or []:
            meta = m.get("CauseMetadata") or {}
            alertes.append({
                "outil": "trivy",
                "regle": m.get("ID"),
                "cible": cible,
                "gravite": m.get("Severity"),
                "titre": m.get("Title"),
                "description": m.get("Description"),
                "correction": m.get("Resolution"),
                "ligne_debut": meta.get("StartLine"),
                "ligne_fin": meta.get("EndLine"),
            })
    return alertes


def normaliser(chemin_rapport):
    """Lit un fichier de rapport Trivy et renvoie les alertes simples."""
    with open(chemin_rapport, encoding="utf-8") as f:
        return normaliser_rapport(json.load(f))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage : python scripts/normaliser_trivy.py rapport.json")
        sys.exit(1)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(normaliser(sys.argv[1]), indent=2, ensure_ascii=False))