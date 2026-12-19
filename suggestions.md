# Suggestions pour AegisAI

Idées classées par priorité. Pour chacune : ce que ça apporte, l'effort estimé et ce qu'on peut écrire dans le CV une fois fait.

## Ordre recommandé

1. Auto-correction (Compose durci + différences)
2. Mesures sur le lab et comparaison des modèles
3. Export SARIF + intégration continue
4. Scanner de Dockerfile
5. Agent avec outils et vérification par nouveau scan
6. Collecteurs de conteneurs en cours d'exécution, SSH et ports
7. Le reste, selon ton temps

---

## 1. Auto-correction (fait en v1 — à raffiner)

**État actuel :** `aegisai/autofix.py` + interface web implémentés (génération d'un Compose durci, diff masquant les secrets, re-scan de vérification, boutons Copier / Télécharger).

- **Ce qu'il reste à améliorer :** remplacer PyYAML par `ruamel.yaml` pour conserver les commentaires et l'ordre exact des clés du fichier original.
- **CV :** « génération automatique de configurations durcies, vérifiée par nouveau scan ».

## 2. Mesures sur le lab et comparaison des modèles

**Idée :** transformer le projet en résultat chiffré, ce que les recruteurs et les professeurs apprécient le plus.

- Créer `lab/expected.json` avec la liste exacte des problèmes attendus.
- Mesurer : taux de détection, faux positifs, et pour chaque modèle (3B contre 7B) la part de priorités correctes et d'identifiants inventés.
- Ajouter une commande `aegisai benchmark`.
- **Effort :** une demi-journée.
- **CV :** « validé sur un lab de N configurations, X % détectées, modèle 7B contre 3B comparés ».

## 3. Export SARIF et intégration continue

- Export SARIF 2.1.0 (tu l'as déjà fait pour DockSentry, donc tu peux réutiliser le code).
- Workflow GitHub Actions qui lance les tests et publie le rapport SARIF dans l'onglet Sécurité de GitHub.
- Option `--fail-on high` : le scan renvoie une erreur si une faille élevée existe, pour bloquer un déploiement.
- **Effort :** quelques heures.
- **CV :** « intégration CI/CD, rapports compatibles GitHub Code Scanning ».

## 4. Scanner de Dockerfile

Nouveau collecteur et nouvelles règles :

- pas d'instruction `USER` (exécution en root)
- `FROM` sans version ou en `latest`
- `ADD` depuis une URL au lieu de `COPY`
- `curl ... | sh` ou `wget ... | bash`
- secrets dans `ENV` ou `ARG`
- `apt-get install` sans nettoyage du cache, `sudo` dans l'image

L'interface détecterait seule si le texte collé est un Dockerfile (il commence par `FROM`). **Effort :** une demi-journée.

## 5. Agent avec outils et vérification

**Idée (v0.3 de la feuille de route) :** passer d'un seul appel au modèle à une vraie boucle d'agent.

- Outils : `get_findings`, `get_asset_context`, `rescan`, `propose_fix`.
- L'agent propose un correctif, le fichier corrigé est re-scanné, et l'agent n'affirme « corrigé » que si le scan le confirme.
- C'est le cœur de ce qui rend le projet « agentique ». **Effort :** 1 à 2 jours. Les petits modèles locaux appellent mal les outils : teste d'abord avec `qwen2.5:7b` ou plus.

## 6. Collecteurs en direct

- **Conteneurs en cours d'exécution :** via le SDK Docker (`docker inspect`), pour détecter les écarts entre le Compose et la réalité.
- **`sshd_config` :** root autorisé, mot de passe autorisé, protocole faible.
- **Ports ouverts :** réutiliser ton projet Network Recon MCP (Nmap).
- Carte de contexte des actifs : quel service est exposé, détient des secrets, tourne en root.
- **Effort :** 2 à 3 jours.

## 7. Autres idées

| Idée | Intérêt | Effort |
|---|---|---|
| Manifestes Kubernetes et Terraform | Couvre l'infrastructure moderne | 2 à 3 jours |
| RAG sur les textes CIS et OWASP | Correctifs avec citations précises | 2 jours |
| Vraie bibliothèque Bklit UI (React + Vite) | Graphiques plus riches, mais demande Node et un build | 2 jours |
| Historique des scans et comparaison entre deux scans | Voir si la sécurité s'améliore | 1 jour |
| Export du rapport (Markdown, HTML, PDF) depuis l'interface | Partager avec un manager | 0,5 jour |
| ~~Filtres par gravité et recherche dans l'interface~~ | *(Fait dans `ui/index.html`)* | — |
| Image Docker d'AegisAI lui-même | Lancement en une commande | 0,5 jour |
| Publication sur PyPI | `pip install aegisai` | 0,5 jour |

## Points techniques à corriger plus tard

- **anime.js hors ligne :** il se charge depuis internet. Pour un fonctionnement 100 % hors ligne, copier le fichier dans `aegisai/ui/vendor/` et le servir depuis le serveur local.
- **Données du paquet :** ajouter `package-data` dans `pyproject.toml` pour que `ui/index.html` soit inclus si on installe sans `-e`.
- **Numéros CIS :** les références citent les titres des contrôles. Les vérifier contre la version du benchmark que tu cites.
- **Tests de l'interface :** aucun test automatique du JavaScript. Un test Playwright simple (charger l'exemple, cliquer sur Scan, vérifier le score) sécuriserait les futures modifications.
- **Modèles locaux :** les petits modèles se trompent parfois de format. Le code corrige les erreurs courantes et réessaie une fois, mais mesure le taux d'échec (voir la suggestion 2).
- **Dépôt Git :** pas encore initialisé. Faire `git init`, un `.gitignore` est déjà prêt, puis publier sur GitHub avec une capture d'écran de l'interface dans le README.

## Ce qu'il faudra mettre à jour dans le CV

- Projet AegisAI : retirer « en cours » quand une première version complète est publiée, ajouter le lien GitHub.
- Ajouter des chiffres dès que la suggestion 2 est faite.
- Ajouter « SARIF, CI/CD » après la suggestion 3.
- Skills : ajouter Ollama, Docker Compose, SARIF si tu les utilises vraiment.

---

## 8. Vision Desktop App (pour en faire un outil utile au quotidien)

### Critique de l'architecture actuelle (pourquoi le mode « onglet navigateur » ne suffit pas)

1. **Friction au lancement :** devoir ouvrir un terminal, activer un `.venv` et lancer `aegisai ui` empêche une utilisation quotidienne rapide.
2. **Pas d'accès au système de fichiers :** `<input type="file">` dans un navigateur lit le contenu mais cache le chemin réel sur le disque. Impossible de surveiller un fichier, scanner un dossier complet ou sauvegarder à côté de l'original.
3. **UX synchrone bloquante :** `POST /api/scan` bloque tant qu'Ollama n'a pas fini (30–120 s sur CPU). Il faut découpler : résultats des règles en <50 ms, puis streaming SSE/NDJSON pour l'analyse IA.
4. **Dépendance réseau résiduelle :** `anime.js` est chargé depuis `cdn.jsdelivr.net`, ce qui casse le mode 100 % hors ligne.

### Architecture Desktop recommandée (2 étapes)

- **Étape 1 — Quick Win (`pywebview` + PyInstaller/Nuitka) :**
  - Envelopper le serveur local `127.0.0.1` + `ui/index.html` dans une fenêtre native (`pywebview`) avec icône dans la barre système (tray) et sélecteur de fichiers/dossiers natif.
  - Zéro réécriture du frontend, exécutable autonome (`.exe` / `.app`) sans Python requis chez l'utilisateur.
- **Étape 2 — Architecture cible (`Tauri v2` + React/TypeScript + Sidecar Python) :**
  - Shell natif léger (~15–20 Mo, WebView2/WKWebView) + API Python locale (FastAPI ou HTTP loopback) en sidecar.
  - Séparation claire : **Collecteurs & Moteur de règles** (Python) ↔ **API locale streamée** (SSE/NDJSON) ↔ **UI modulaire** (éditeur YAML, diff côte à côte, graphe des chemins d'attaque).

### Fonctionnalités qui rendent l'app vraiment utile

| Fonctionnalité | Valeur concrète pour l'utilisateur |
|---|---|
| **Scanner de Workspace (dossier)** | Ouvrir un dépôt entier : détection auto de `docker-compose*.yml`, `Dockerfile*`, `.env*`, et vue globale du risque projet. |
| **File Watcher (mode sentinelle)** | Surveiller le fichier ouvert sur disque : re-scan automatique en <50 ms à chaque `Ctrl+S` dans VS Code, avec notification desktop si une faille critique apparaît. |
| **Historique local (SQLite)** | Sauvegarder les scans dans `~/.aegisai/history.db` pour comparer avant/après, suivre l'évolution du score et exporter en Markdown / SARIF / HTML. |
| **Sync Docker Engine (read-only)** | Comparer le Compose déclaré avec les conteneurs réellement lancés (`docker inspect`) pour repérer les dérives (ex. vieux conteneur encore en `root` ou port exposé). |
| **Streaming IA + 100 % Offline** | Afficher score, règles et auto-fix immédiatement, streamer les priorités Ollama ensuite, et embarquer `anime.js` dans `aegisai/ui/vendor/`. |
| **Bouton « Appliquer avec backup »** | Écrire le fichier durci à côté de l'original (ou créer `docker-compose.yml.bak` avant écriture) depuis l'app desktop, avec annulation possible. |

---

## 9. Concepts IA avancés (Data Ingestion, RAG, Agentique & Évaluation)

Idées pour passer d'un simple appel LLM (« one-shot prompt ») à une véritable architecture **AI Engineering / RAG local** tout en gardant le principe fondamental d'AegisAI : *les règles trouvent les faits, l'IA les contextualise et les explique avec des sources vérifiables*.

### A. Data Ingestion / Digestion (Pipeline ETL documentaire local)
- **Sources à ingérer :** fiches OWASP Docker Security & Secrets Management, contrôles CIS Docker Benchmark, documentation officielle Docker Compose, et notes internes d'entreprise (politiques de sécurité).
- **Chunking sémantique :** découper par titre/contrôle (pas par nombre fixe de caractères) afin de préserver un contrôle complet par chunk, avec métadonnées (`source`, `control_id`, `category`, `tags`).
- **Déduplication & mise à jour incrémentale :** hacher chaque chunk (SHA-256) pour ne ré-indexer que ce qui a changé lors d'une mise à jour des docs.
- **Embeddings 100 % locaux :** utiliser Ollama (`nomic-embed-text` ou `mxbai-embed-large`) + stockage embarqué sans serveur externe (`sqlite-vec`, LanceDB ou Chroma local dans `~/.aegisai/rag.db`).

### B. RAG Hybride & Reranking
- **Recherche hybride (BM25 + Vectoriel) :** combiner la recherche lexicale (indispensable pour des termes exacts comme `SYS_ADMIN`, `seccomp:unconfined`, `AEG-003`) et la recherche sémantique (pour les concepts).
- **Reranking & compression de contexte :** ne garder que les 2 ou 3 chunks les plus pertinents afin de ne pas saturer la fenêtre de contexte des petits modèles locaux (`3B`/`7B`).
- **Citations forcées (Grounded Generation) :** obliger le modèle à citer l'ID du chunk source (`[OWASP-DS-04]`) dans chaque recommandation et rejeter toute citation inexistante.

### C. Graph-RAG / Carte de contexte des actifs
- **Modélisation en graphe :** représenter services, ports exposés, volumes partagés, réseaux Docker et secrets comme des nœuds et arêtes (`NetworkX` ou table d'adjacence SQLite).
- **Contexte multi-sauts pour le LLM :** au lieu d'envoyer une liste plate de services, injecter le sous-graphe d'exposition (ex. `web (port 8080) ──▶ réseau frontend ──▶ api ──▶ db (secret en clair)`). Le modèle comprend mieux l'impact réel sans inventer de liens.

### D. Boucle agentique avec vérification (Reflect / Self-Correction)
- **Cycle `Plan → Patch → Re-scan → Critique` :** l'agent propose un patch YAML, appelle l'outil interne `rescan`, vérifie que les failles ciblées ont disparu et qu'aucune régression n'apparaît, puis ajuste sa réponse si le score n'a pas progressé.
- **Sortie structurée garantie :** utiliser le mode `format` (JSON Schema) d'Ollama pour réduire à ~0 % les erreurs de parsing sur les modèles 3B/7B.

### E. AI EvalOps, Cache sémantique & Garde-fous
- **Métriques RAG & Agent (`aegisai benchmark --ai`) :** mesurer sur le lab :
  - *JSON Validity Rate* (taux de réponses valides au 1er essai),
  - *Hallucination Rate* (IDs de failles ou citations inventés),
  - *Faithfulness* (la remédiation correspond-elle aux chunks récupérés ?),
  - *Latence* (3B vs 7B vs 8B).
- **Cache sémantique local :** mettre en cache (SQLite) les analyses IA par hash du payload anonymisé + modèle, pour obtenir une réponse instantanée si la même configuration est re-scannée.

### F. Filtre anti-bloat : utile vs sur-ingénierie pour AegisAI

| Concept | Verdict | Pourquoi (réalité du projet) |
|---|---|---|
| **JSON Schema (`format`) + EvalOps** | **Indispensable** | Les modèles 3B/7B cassent souvent le JSON ou inventent des IDs. Corriger ça et le mesurer améliore directement la fiabilité. |
| **Cache sémantique SQLite** | **Indispensable** | ~20 lignes de code, évite d'attendre 30–120 s sur CPU quand on re-scanne le même fichier. |
| **RAG léger (SQLite FTS5 / BM25)** | **Utile si minimal** | Évite les faux numéros CIS. **Ne pas** installer Chroma/LangChain/serveur vectoriel : un index FTS5 sur ~150 contrôles CIS/OWASP suffit largement. |
| **Boucle agentique (`rescan`)** | **Utile sur cas ciblés** | Pertinent pour vérifier les correctifs YAML générés par l'IA que `autofix.py` ne fait pas seul (ex. `user` non-root). |
| **Pipeline ETL lourd / PDF / Graph-RAG** | **À éviter (bloat)** | `rules/analysis.py` (`find_chains`) calcule déjà les chemins d'attaque en <1 ms, et un fichier Compose fait 3–15 services. Pas besoin de `NetworkX` ni de parseurs PDF complexes. |

---

## 10. Pour un humain au quotidien (confort, zéro fatigue d'alerte)

Ce qui fait la différence entre un projet technique impressionnant et une app qu'on garde vraiment ouverte tous les jours :

| Idée | Pourquoi un humain l'apprécie | Effort |
|---|---|---|
| **Bouton « Ignorer » (`.aegisaiignore`)** | Évite la fatigue d'alerte quand un port public (`80:80`) ou un montage est voulu et assumé (avec motif). | 0,5 jour |
| **Profil `Dev` vs `Prod`** | En local, certains avertissements (`AEG-008` `:latest`, port `8080`) sont moins graves qu'en production. | 0,5 jour |
| **Audit `.env` + `.gitignore`** | Vérifie en 2 ms si `.env` est bien ignoré par Git et repère les mots de passe triviaux (`admin123`, `changeme`). | 0,5 jour |
| **Numéro de ligne + « Ouvrir dans VS Code »** | Cliquer sur une faille ouvre directement `code -g docker-compose.yml:14` à la bonne ligne. | 0,5 jour |
| **Diff côte à côte + bouton « Annuler (.bak) »** | Plus lisible qu'un diff unifié brut, avec restauration instantanée si le durcissement casse l'app. | 1 jour |
| **Export HTML autonome (1 clic)** | Envoyer un rapport lisible à un collègue, un client ou un prof sans qu'il ait besoin d'installer AegisAI. | 0,5 jour |
| **Installeur `.exe` / `.dmg` + icône Tray** | Double-cliquer pour lancer l'app sans terminal ni `.venv`, avec notification discrète en tâche de fond. | 1 jour |

---

## 11. Prochaines évolutions (sécurité & confort avancé)

| Idée | Ce que ça apporte | Effort |
|---|---|---|
| **Voix 100 % hors ligne (`faster-whisper` / `whisper.cpp`)** | La Web Speech API dépend du navigateur/cloud ; un modèle Whisper local dans `aegisai desktop` garantit la dictée vocale (EN / FR / Tunisien) même sans internet et dans WebView2. | 1 jour |
| **Scan de vulnérabilités d'images (intégration Trivy / Grype)** | Complète l'audit de config par la détection des CVE connues dans les images (`nginx:1.25`, `postgres:16`) si `trivy` est installé. | 0,5 jour |
| **Audit `.env` & `.gitignore`** | Vérifie en 2 ms que `.env` n'est pas suivi par Git et alerte sur les mots de passe faibles ou par défaut. | 0,5 jour |
| **Bouton « Ignorer » (`.aegisaiignore`)** | Permet de masquer une alerte assumée (ex. port web `80:80`) avec justification pour éviter la fatigue d'alerte. | 0,5 jour |
| **Profils `Dev` vs `Prod`** | Règles assouplies en dev local (`:latest`, ports locaux) et strictes avant mise en production. | 0,5 jour |
| **Surveillance en arrière-plan + notifications OS** | Si le monitoring conteneurs détecte un pic CPU/débit réseau suspect, envoyer une alerte desktop native même fenêtre minimisée. | 0,5 jour |
| **Manifestes Kubernetes (`Deployment` / `Pod`)** | Étendre le moteur de règles (`privileged`, `hostNetwork`, `runAsNonRoot`) aux YAML Kubernetes. | 1 à 2 jours |
