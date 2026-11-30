import json
import subprocess
import sys
import tempfile
from pathlib import Path

from normaliser_trivy import normaliser_rapport

TAILLE_MAX = 100_000  # caractères
DELAI_MAX = 120       # secondes


class ErreurScan(Exception):
    """Le scan n'a pas pu être exécuté ou son résultat est inutilisable."""


def scanner_dockerfile(contenu):
    """Analyse le texte d'un Dockerfile avec Trivy et renvoie une liste d'alertes simples."""
    if not isinstance(contenu, str) or not contenu.strip():
        raise ErreurScan("Le contenu du Dockerfile est vide.")
    if len(contenu) > TAILLE_MAX:
        raise ErreurScan("Le contenu du Dockerfile est trop long.")

    # Dossier temporaire : supprimé automatiquement à la fin.
    with tempfile.TemporaryDirectory() as dossier:
        (Path(dossier) / "Dockerfile").write_text(contenu, encoding="utf-8")
        try:
            resultat = subprocess.run(
                ["trivy", "config", "--format", "json", "--quiet", dossier],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=DELAI_MAX,
            )
        except FileNotFoundError:
            raise ErreurScan("Trivy n'est pas installé sur cette machine.")
        except subprocess.TimeoutExpired:
            raise ErreurScan("Le scan a dépassé le délai autorisé.")

    if resultat.returncode != 0:
        raise ErreurScan("Trivy a échoué (code %s)." % resultat.returncode)
    try:
        rapport = json.loads(resultat.stdout)
    except json.JSONDecodeError:
        raise ErreurScan("Le rapport de Trivy est illisible.")
    return normaliser_rapport(rapport)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage : python scripts/scanner.py chemin_du_Dockerfile")
        sys.exit(1)
    sys.stdout.reconfigure(encoding="utf-8")
    texte = Path(sys.argv[1]).read_text(encoding="utf-8")
    print(json.dumps(scanner_dockerfile(texte), indent=2, ensure_ascii=False))