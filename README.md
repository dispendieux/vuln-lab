<div align="center">

# 🧪 vuln-lab

**Une API de notes volontairement vulnérable, pour montrer un pipeline DevSecOps qui bloque, puis le tri et la correction de chaque faille.**

⚠️ Code vulnérable à dessein. Ne jamais déployer. Tous les secrets sont factices.

</div>

---

## Avant / après

| | Branche | Gitleaks | Semgrep | Trivy | Politiques | Run |
| --- | --- | --- | --- | --- | --- | --- |
| 🔴 Avant | [`before`](../../tree/before) | ❌ 3 | ❌ 7 | ❌ 10 | ❌ 1 | [voir le run](../../actions/runs/49211811806) |
| 🟢 Après | [`main`](../../tree/main) | ✅ 0 | ✅ 0 | ✅ 0 | ✅ 0 | [voir le run](../../actions/runs/49212520806) |

Les contrôles viennent de [secure-pipeline](https://github.com/dispendieux/secure-pipeline), appelé en quelques lignes dans [`.github/workflows/ci.yml`](.github/workflows/ci.yml) et épinglé par SHA de commit.

## Le tri : la partie qui compte

**22 alertes brutes → 9 problèmes réels, 1 faux positif, 2 failles manquées par les outils.**

→ [**TRIAGE.md**](TRIAGE.md) : registre complet, réévaluation de chaque sévérité, priorités, et ce que j'ai changé dans le pipeline après avoir constaté des faux négatifs.

## Les failles

| ID | Faille | Trouvée par | Priorité | Correction |
| --- | --- | --- | --- | --- |
| SEC-01 | Clés AWS et GitHub dans l'historique Git | Gitleaks | P1 | révocation + réécriture d'historique |
| VULN-01 | Injection SQL | Semgrep | P1 | [requête paramétrée](../../commits/main) |
| VULN-04 | Secret JWT codé en dur | Semgrep (règle ajoutée) | P1 | secret via l'environnement |
| VULN-05 | IDOR | **revue manuelle** | P1 | contrôle du propriétaire |
| VULN-06 | Injection de commande | Semgrep (règle ajoutée) | P1 | `execFile` + liste blanche |
| VULN-02 | XSS stockée | Semgrep | P2 | `textContent` + CSP |
| VULN-07 | Conteneur root, image non épinglée | Trivy, Semgrep, Conftest | P2 | digest + `USER node` |
| VULN-03 | 9 CVE HIGH dans 4 bibliothèques | Trivy | P2–P3 | mises à jour |
| FP-01 | Concaténation SQL sur une liste blanche | Semgrep | — | faux positif justifié |

Chaque correction est un commit séparé : `git log --oneline main`.

## Lancer en local

```bash
npm ci
JWT_SECRET="$(openssl rand -hex 32)" npm start   # http://localhost:3000
npm test
```
