import json
import sys


def normaliser(chemin_rapport):
    """Lit un rapport Trivy (config) et renvoie une liste d'alertes simples."""
    with open(chemin_rapport, encoding="utf-8") as f:
        rapport = json.load(f)

    alertes = []
    for resultat in rapport.get("Results", []):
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


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage : python scripts/normaliser_trivy.py rapport.json")
        sys.exit(1)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(normaliser(sys.argv[1]), indent=2, ensure_ascii=False))