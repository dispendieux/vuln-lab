# Tri des findings

> Lancer des scanners est facile. Ce document montre comment j'interprète leurs résultats : ce qui est réel, ce qui ne l'est pas, et dans quel ordre corriger.

**Données d'entrée** : le run rouge de la branche [`before`](../../tree/before) (4 contrôles sur 4 en échec), puis le run vert de `main`.

## Résumé

| | Findings bruts | Problèmes réels distincts | Faux positifs | Manqués par les outils |
| --- | --- | --- | --- | --- |
| Gitleaks | 3 | 1 | 0 | 1 (secret JWT, faible entropie) |
| Semgrep | 7 | 5 | 1 | 1 (IDOR) |
| Trivy | 10 (9 CVE + 1 config) | 4 bibliothèques + 1 config | 0 | — |
| Conftest | 1 refus + 1 avertissement | 1 (déjà vu par Trivy et Semgrep) | 0 | — |
| **Total** | **22** | **9** | **1** | **2** (+2 au premier run, corrigés dans le pipeline) |

22 alertes, 9 problèmes réels. Le travail de tri consiste surtout à **dédupliquer** (un même Dockerfile signalé par trois outils), à **écarter le bruit** (un faux positif justifié), et à **chercher ce que les outils n'ont pas vu**.

## Méthode de priorisation

La sévérité affichée par l'outil n'est qu'un point de départ. Je la réévalue avec trois questions :

1. **Atteignable ?** Le code vulnérable est-il réellement appelé avec une donnée que l'attaquant contrôle ?
2. **Impact ?** Lecture de données, prise de contrôle d'un compte, exécution de code, déni de service ?
3. **Prérequis ?** Faut-il être authentifié, ou qu'une victime fasse une action ?

| Priorité | Signification | Délai visé |
| --- | --- | --- |
| P1 | Exploitable maintenant, impact fort | Avant tout merge |
| P2 | Exploitable sous conditions, ou impact limité (DoS) | Sprint en cours |
| P3 | Non exploitable dans notre usage, mais correctif simple | Avec les mises à jour courantes |

## Registre

| ID | Outil(s) | Finding | Sévérité outil | Verdict | Analyse | Priorité | Correction |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SEC-01 | Gitleaks | `aws-access-token`, `generic-api-key`, `github-pat` dans `config/deploy.env` (commit `86d0ddd`) | — | **Vrai positif** | 3 alertes, 1 incident. Le fichier a été « supprimé » au commit suivant, mais il reste dans l'historique : n'importe qui clonant le dépôt le récupère. Clés factices ici ; en réel, on **révoque d'abord**, on nettoie ensuite. | P1 | Révocation (simulée), historique de `main` réécrit sans ces commits |
| VULN-01 | Semgrep | Requête SQL concaténée dans `/notes/search` | ERROR | **Vrai positif** | Paramètre `q` contrôlé par tout utilisateur connecté. Un `UNION SELECT` permet de lire toutes les notes et la table `users`, mots de passe compris. | P1 | Requête paramétrée |
| VULN-04 | Semgrep (règle ajoutée) | Secret JWT codé en dur (2 alertes : `sign` et `verify`) | ERROR | **Vrai positif** | Quiconque lit le code peut forger un jeton au nom de n'importe quel utilisateur. 2 alertes, 1 problème. | P1 | Secret lu depuis l'environnement (32 caractères min.), algorithme `HS256` imposé, expiration 1 h |
| VULN-06 | Semgrep (règle ajoutée) | `execSync("ping -c 1 " + host)` | ERROR | **Vrai positif** | `host=8.8.8.8;id` exécute une commande arbitraire sur le serveur : exécution de code à distance. | P1 | Liste blanche de caractères, `execFile` sans shell, `--` avant l'argument |
| VULN-05 | **Aucun** (revue manuelle) | IDOR sur `/notes/:id` | — | **Vrai positif manqué** | Alice lit les notes de Bob en changeant l'identifiant. Faille de logique : aucun outil statique ne sait qui doit voir quoi. | P1 | Filtre `owner = ?`, 404 si la note n'est pas la sienne |
| VULN-02 | Semgrep | `innerHTML = note.content` | ERROR | **Vrai positif** | XSS stockée : une note piégée s'exécute chez celui qui l'affiche. Combinée à VULN-05, elle touche d'autres comptes. | P2 | `textContent`, CSP stricte, `nosniff` |
| VULN-07 | Trivy `DS-0002`, Semgrep `missing-user`, Conftest | Pas d'instruction `USER` : conteneur en root ; image `node:18` non épinglée | HIGH | **Vrai positif** | 3 outils, 1 problème. Root dans le conteneur aggrave toute RCE (VULN-06) : évasion facilitée. | P2 | `node:22-alpine` épinglée par digest, `USER node`, dépendances de prod seulement |
| VULN-03a | Trivy | `body-parser` 1.19.0 : CVE-2024-45590, CVE-2026-111181 | HIGH | **Vrai positif** | Déni de service. Atteignable : `express.json()` parse chaque requête. | P2 | express 4.22.3 |
| VULN-03b | Trivy | `qs` 6.7.0 : CVE-2022-24999 | HIGH | **Vrai positif** | Déni de service par pollution de prototype. Atteignable : Express parse chaque query string. | P2 | express 4.22.3 |
| VULN-03c | Trivy | `path-to-regexp` 0.1.7 : CVE-2024-45296, CVE-2024-52798, CVE-2026-4867 | HIGH | **Vrai positif, peu exploitable** | ReDoS qui demande des routes avec plusieurs paramètres dans un même segment. Nos routes n'ont qu'un paramètre par segment. | P3 | express 4.22.3 |
| VULN-03d | Trivy | `lodash` 4.17.20 : CVE-2021-23337, CVE-2026-4800 | HIGH | **Vrai positif, non atteignable** | CVE-2021-23337 vise `_.template`, jamais appelé (seul `_.get` est utilisé). Je n'ai pas analysé en détail la fonction visée par CVE-2026-4800. Dans le doute, on applique le correctif. | P3 | lodash 4.18.1 |
| VULN-03e | Trivy | `jsonwebtoken` 8.5.1 : CVE-2022-23539 | HIGH | **Vrai positif, non atteignable** | Concerne l'usage de types de clés anciens (asymétriques). Nous signons en HS256 avec un secret partagé. | P3 | jsonwebtoken 9.0.3 |
| FP-01 | Semgrep | Concaténation dans `ORDER BY` de `/notes` | ERROR | **Faux positif** | `order` vient de `SORTS[req.query.sort] \|\| "id ASC"` : il ne peut valoir qu'une des trois chaînes du code. Une colonne de tri ne peut pas être paramétrée en SQL : une liste blanche est la bonne pratique. | — | `nosemgrep` ciblé sur cette règle et cette ligne, avec justification |

## Ce que les outils ont manqué, et ce que j'en ai fait

| Manqué | Pourquoi | Action |
| --- | --- | --- |
| Secret JWT codé en dur (VULN-04) | Gitleaks ne le voit pas : la chaîne n'a pas une forme de clé connue et son entropie est faible. Au premier run, la règle Semgrep communautaire existait mais n'était pas en sévérité ERROR, donc non bloquante. | Règle `jwt-hardcoded-secret` ajoutée à [secure-pipeline](https://github.com/dispendieux/secure-pipeline/blob/main/semgrep-rules/web.yml). |
| Injection de commande (VULN-06) | Même cause : règle communautaire présente mais non bloquante. | Règle `command-injection-child-process` ajoutée. |
| IDOR (VULN-05) | Aucun outil statique ne connaît les règles d'autorisation métier. | Revue manuelle. Prochaine étape : un test d'autorisation automatique (Alice ne lit pas Bob) et le scan dynamique ZAP sur le site déployé. |

Leçon : **un pipeline vert ne prouve pas l'absence de faille**. Il prouve que les failles connues de ces outils, au seuil choisi, sont absentes. Le seuil (`--severity ERROR`) est un compromis entre bruit et couverture : je l'ai gardé, et j'ai ajouté des règles ciblées plutôt que d'abaisser le seuil pour tout le monde.

## Pourquoi réécrire l'historique (SEC-01)

Supprimer un fichier ne le retire pas de Git. Dans un vrai incident :

1. **Révoquer** la clé immédiatement : elle doit être considérée comme compromise dès son push.
2. Vérifier dans les journaux du fournisseur (CloudTrail, journal d'audit GitHub) si elle a été utilisée.
3. **Réécrire l'historique** (`git filter-repo` ou rebase) puis forcer le push, pour qu'elle ne se propage plus.
4. Ajouter Gitleaks en pre-commit pour bloquer la prochaine avant le push.

Ici, la branche `before` garde volontairement l'historique d'origine comme preuve du run rouge. Les clés sont factices et ne donnent accès à rien.
