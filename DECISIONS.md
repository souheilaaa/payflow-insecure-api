# 📑 Décisions de sécurité et triage (`payflow-insecure-api`)

**Auteur(s) :** Souhila Achour et Clement Linossier*

Les 7 workflows sont verts sur `main` : tests, Gitleaks, TruffleHog, Semgrep, Trivy FS, Trivy Image, Checkov.

---

## 1. Secrets : Gitleaks, TruffleHog et révocation

* **Ce qu'on a trouvé au départ :** Gitleaks a remonté **5 alertes**.
  * Dans le fichier `.env`, ajouté puis « supprimé » dans le commit `2a17b1d` : une clé Stripe et une clé Anthropic. Le fichier avait disparu du code, mais il restait **lisible dans l'historique Git**.
  * Dans `app/config.py` : `JWT_SIGNING_KEY` et `STRIPE_WEBHOOK_SECRET`, écrits en clair.
  * Dans `tests/test_api.py` : une **fausse** clé `sk_test_…`, utilisée par les tests.
* **Ce qu'on a fait :**
  1. **Code :** les secrets ne sont plus écrits dans le code. Ils sont lus au démarrage avec `os.getenv("PAYFLOW_JWT_SIGNING_KEY")` et `os.getenv("PAYFLOW_STRIPE_WEBHOOK_SECRET")`.
  2. **Historique :** `git filter-repo --invert-paths --path .env --replace-text replacements.txt` a réécrit **tous** les commits : le `.env` est retiré, et les 2 secrets de `config.py` deviennent `***REMOVED***`. Ensuite, un `git push --force`.
     * Un simple `git rm` ne suffit pas : le secret reste dans les anciens commits.
  3. **Résultat :** Gitleaks et TruffleHog trouvent **0 secret** sur tout l'historique. La CI utilise `fetch-depth: 0` pour scanner tous les commits, pas seulement le dernier.
* **Preuve live TruffleHog :** *(à compléter : secret temporaire sans droits créé le JJ/MM → `trufflehog --only-verified` le marque **Verified** (capture) → secret supprimé à HHhMM → nouveau scan : **0 verified** (capture))*.
* **Pourquoi on révoque en premier :** dès qu'un secret a été poussé, il faut le considérer comme **volé**. Des robots scannent GitHub en continu. Réécrire l'historique cache le secret, mais il fonctionne toujours. **Seule la révocation le rend inutilisable.** L'ordre est donc : **révoquer → purger → prévenir.**
* **L'exception dans `.gitleaks.toml` :** on ignore **uniquement** la fausse clé des tests, avec `condition = "AND"`. Il faut à la fois le bon fichier (`tests/test_api.py`) **et** la valeur exacte (`sk_test_51PayFlowUnitTestMockKey0…`). Si quelqu'un ajoute un vrai secret dans ce même fichier, il sera quand même détecté. Toutes les autres règles de Gitleaks restent actives (`useDefault = true`).

---

## 2. SAST : 3 vraies failles corrigées + 1 faux positif (`app/main.py`)

| Faille | Source (entrée de l'attaquant) → Sink (fonction dangereuse) | Correction |
|---|---|---|
| Injection SQL (CWE-89) | `merchant_id` → `cursor.execute(f"…'{merchant_id}'")` | requête paramétrée avec `?` : la donnée ne peut plus devenir du SQL |
| Injection de commande (CWE-78) | `host` → `subprocess.check_output(…, shell=True)` | regex stricte (lettres, chiffres, `.` et `-` seulement), sinon erreur 400 ; plus aucun shell appelé |
| Désérialisation YAML (CWE-502) | `config_yaml` → `yaml.load(Loader=yaml.Loader)` | `yaml.safe_load` : il ne crée que des données simples, il n'exécute jamais de code |

* **Faux positif :**
  * Endpoint : `GET /invoices/{invoice_id}/etag`.
  * Règle Semgrep : `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`.
* **Pourquoi ce n'est pas un vrai risque :**
  * MD5 est cassé **pour la sécurité** (mots de passe, signatures).
  * Ici, il sert seulement à fabriquer un **ETag** : une étiquette de cache HTTP qui permet de savoir si une facture a changé.
  * Les données hachées (id, montant, devise) sont déjà renvoyées par l'API : il n'y a rien de secret à protéger.
  * Le test `test_invoice_cache_etag_format` impose ce format (32 caractères hexadécimaux, attendus par le CDN). On ne peut donc pas le changer sans casser le contrat.
* **Comment on l'a documenté :**
  * `usedforsecurity=False` dit à Python lui-même que ce hash n'est pas utilisé pour la sécurité ;
  * `# nosemgrep: <règle exacte>`, **sur cette seule ligne**, avec la justification écrite juste au-dessus.

---

## 3. SCA : dépendances directes vs transitives et reachability

* **Exemple concret dans ce projet :**
  * Nous n'avons jamais installé `starlette` nous-mêmes : c'est `fastapi` (dépendance **directe**) qui l'installe (dépendance **transitive**). Et `starlette 0.35.1` avait la faille CVE-2024-47874.
  * De la même façon, `urllib3` arrive via `requests`, et `h11` via `uvicorn` et `httpx`.
  * Trivy FS ne lit que ce qui est **écrit** dans `requirements.txt` : il ne voyait donc pas `starlette`.
* **Ce qu'on a fait :**
  * mise à jour des dépendances directes ;
  * **épinglage** des transitives (`starlette`, `urllib3`, `h11`) dans `requirements.txt` : on contrôle leur version, et Trivy peut les surveiller.
  * Résultat : **28 CVE → 0**, et les tests passent toujours (6/6).
  * `.trivyignore` n'a pas été nécessaire. Son format aurait été `CVE-XXXX exp:AAAA-MM-JJ` + une justification en commentaire.
* **Comment vérifier si une faille est atteignable (reachability) :**
  1. Notre code **importe**-t-il la bibliothèque ?
  2. Appelle-t-il la **fonction vulnérable** ? (par exemple, `grep` sur le code)
  3. Un **attaquant** peut-il envoyer une donnée jusque-là ?
  4. La **configuration** active-t-elle ce code ?

  Si la réponse est non, la faille est **non atteignable**. Elle peut passer en P4, avec une date de revue, car le code peut évoluer (*Code Drift*).

---

## 4. Conteneur : avant / après

| Mesure | `Dockerfile` initial | `Dockerfile` durci (multi-stage, Distroless, non-root) |
| :--- | :---: | :---: |
| **Taille de l'image** | 1,8 Go | **155 Mo** |
| **Utilisateur** | `root (0)` | **`nonroot` (UID 65532)** |
| **Shell / `curl` / `nc` / `apt`** | présents | **absents** (Distroless) |
| **Trivy HIGH / CRITICAL (toutes)** | 503 (dont 6 CRITICAL) | **34 (0 CRITICAL)** |
| **Trivy HIGH / CRITICAL corrigeables** (règle de la CI) | 183 | **0** |

* **Ce qui a changé :**
  * **Étape 1 (« builder »)** : on installe les bibliothèques dans un Debian 13 léger, puis on retire `pytest` et `pip`. Cette étape est jetée à la fin.
  * **Étape 2** : on copie **seulement** les bibliothèques et le dossier `app` dans l'image Distroless de Google, qui contient Python et rien d'autre.
  * Le `.dockerignore` empêche `.git`, `.env`, `tests` et `infra` d'entrer dans l'image.
* **Les 34 failles restantes** viennent de paquets du système de base **sans correctif publié** (`ignore-unfixed`). On ne peut rien y faire aujourd'hui. On les surveille, et elles disparaîtront avec la prochaine mise à jour de l'image Distroless.
* **Si on doit dépanner en production** sans shell : `kubectl debug`, qui ajoute temporairement un conteneur d'outils à côté de l'appli.

---

## 5. IaC : Checkov (Terraform + Kubernetes)

* **Au départ :** 23 erreurs Terraform + 19 erreurs Kubernetes. **Après : 0**.
* **Terraform (`infra/main.tf`) :**
  * le bucket n'est plus public (`allUsers` est remplacé par le compte de service de l'API), avec versioning et `public_access_prevention` ;
  * SSH n'est ouvert que depuis Google IAP (`35.235.240.0/20`), au lieu de `0.0.0.0/0` ; le port 5432 n'est plus exposé ;
  * Cloud SQL n'a plus d'IP publique, et il a SSL obligatoire, des sauvegardes, une protection contre la suppression et des journaux (pgAudit).
* **Kubernetes :**
  * non-root (65532), `privileged: false`, `allowPrivilegeEscalation: false` ;
  * `readOnlyRootFilesystem` (avec un `/tmp` jetable pour SQLite), `drop: ALL`, seccomp ;
  * limites CPU et mémoire, sondes `/health`, image au tag versionné `1.0.0` (pas `:latest`) ;
  * une **NetworkPolicy** : on n'entre que par le port 8000, et aucune sortie n'est autorisée.
* **3 exceptions justifiées**, chacune avec une raison, un validateur et une date de revue :
  * `CKV_GCP_62` : les logs d'accès au bucket sont centralisés au niveau de l'organisation (validé AppSec, revue le 2027-06-30) ;
  * `CKV_GCP_79` : la version PostgreSQL 15 est imposée par l'application, et la montée de version est planifiée (validé AppSec, revue le 2027-06-30).
  * `CKV_K8S_43` (dans `k8s-deployment.yaml`) : l'image n'est pas fixée par digest dans le fichier, car le digest `sha256` est injecté par la CD au déploiement ; le tag `1.0.0` est immuable dans le registre (validé AppSec, revue le 2027-06-30).

---

## 6. Priorisation automatique : Trivy brut vs mock enrichi

**Formule :** Score = Contexte (1-3) × Sévérité (1-3) × Exploitabilité (0-3)

| Priorité | Délai | Mock enrichi (12) | Trivy réel (28) |
|---|---|:---:|:---:|
| P0 (≥ 18) | < 24 h | 2 | 0 |
| P1 (12-17) | 7 jours | 2 | 0 |
| P2 (6-11) | 30 jours | 2 | 12 |
| P3 (2-5) | 90 jours | 3 | 16 |
| P4 (0-1) | clôturé | 3 | 0 |

* **Ce qui manque à un scanner brut comme Trivy :**
  * l'**exposition** de l'actif (Internet ou interne) ;
  * le statut **CISA KEV** (la faille est-elle exploitée en vrai ?) ;
  * la **reachability** (le code vulnérable est-il appelé ?).

  Sans ces informations, il met tout au même niveau : **aucun P0**, tout est P2 ou P3. Les vraies urgences sont noyées dans la masse.
* **Pourquoi le CVSS seul ne suffit pas :**
  * `xz-utils` (CVSS **10.0**) et `jackson-databind` (CVSS **9.8**) tombent en **P4**, car ils sont **non atteignables** : exploitabilité = 0, donc score = 0.
  * À l'inverse, `starlette` (CVSS **8.7**) monte en **P0**, car elle est **exploitée activement** (CISA KEV) sur une API exposée à Internet (3 × 2 × 3 = 18).
  * 👉 **On corrige d'abord ce qui est réellement exploitable, pas ce qui a la plus grosse note.**
