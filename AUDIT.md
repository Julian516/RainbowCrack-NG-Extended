# Audit production — RainbowCrack-NG Extended

**Objet** : préparation à l'utilisation en production (cluster Debian 13, machines i5/8 Go RAM, 7 workers + 1 master) pour une étude temps-mémoire sur chaînes cryptographiques de tables arc-en-ciel SHA-256 vs Argon2id, avec multi-threading sur la **génération** (`rtgen`), le **tri** (`rtsort`) et le **craquage** (`rcrack`).

| | |
|---|---|
| Date | 2026-12-10 |
| Périmètre | Arbre de travail de `feature/argon2id-bench` (état capturé avant audit) |
| Plateforme audité | WSL2 / Ubuntu (GCC 15.2, OpenSSL 3, libargon2) — **prévalidation** |
| Plateforme cible | Debian 13, Linux x86-64 |
| Références de versionnage | baseline `948048f` (tag `audit-20261210-baseline`) · correctifs `adfb14c` (tag `audit-20261210-hardened`) · seconde passe `989513d` (tag `audit-20261210-second-pass`) · quatrième passe `8068409` (tag `audit-20261210-fourth-pass`) sur la branche `audit/prod-hardening-20261210` |

## Verdict actuel — quatrième passe du 10 décembre 2026

**Les deux fausses acceptations sont fermées sur `8068409`.** La plage et l'empreinte de l'alphabet chargé sont persistées (`rcng-params-v1`) avant la première écriture et vérifiées à chaque reprise ; le seal v3 enregistre l'alphabet capturé au démarrage ; le chemin « table complète » valide les départs des enregistrements contre la plage demandée. Les tests automatiques de [§11](#quatrieme-passe) échouent sur `62ee510` et passent sur ce commit, en complet comme en partiel.

**Il reste, avant de confier plusieurs jours de calcul aux sept nœuds :** la reprise entre deux nœuds Debian sur le NFS réel (écrivain A refusé sur B, interruption, reprise depuis B, table/bitmaps/CSV identiques au témoin ininterrompu) et la qualification de la garantie attendue après coupure de courant (M2, §10). Les écarts sur le premier checkpoint, le dernier lot incomplet de `rcrack` et la restauration du bitmap restent suivis en §10.

## Verdict historique de la troisième passe

**Feu rouge pour les campagnes de production MIRAGE sur `a096cb0`.** Deux essais sur des tables synthétiques montrent que `rtgen --resume` peut accepter une table qui ne correspond ni à l’alphabet revendiqué dans son manifeste, dans un cas, ni à la plage demandée, dans l’autre. Les suites nominales réussissent. La durabilité locale annoncée en M2 reste incomplète et la recette Debian/Slurm/NFS reste à faire. Les observations, critères de fermeture et commandes figurent en [§10](#troisieme-passe).

## Verdict historique des deux premières passes

**Prévalidation WSL : OK sous conditions** — aucun défaut mémoire ou de concurrence détecté sur les chemins exercés ; déterminisme vérifié de 1 à 64 threads ; reprise après SIGKILL exacte ; erreurs explicites sur entrées corrompues et mémoire insuffisante.

**« Prêt pour les campagnes » : verdict réservé** au passage sur un vrai nœud Debian 13/Slurm, en particulier pour la validation NFS de la reprise et des verrous (voir §7). Le vote de prévalidation repose sur les preuves ci-dessous.

## 1. Critères de feu vert ↔ preuves

| Critère | Preuve collectée | Résultat |
|---|---|---|
| Résultats conformes aux références | `argon2bench` (digests de référence indépendants, les 2 profils) ; `check_argon2id.py` ; `check_rtgen.py` ; recouvrement déterministe de `RuntimeTests` | ✅ |
| Activité parallèle mesurée | `generation_threads_used` = threads demandés ; `peak_lookup_workers_used` 1→8 ; `threads_used` rtsort ; CPU ≫ wall (jusqu'à 7,2×) ; speedups mesurés (voir §4) | ✅ |
| Reprise exacte (SIGKILL) | rtgen tué à 2048/4000 chaînes → `--resume` byte-identique (table + bitmaps) ; rtsort tué avec 2 blocs checkpointés → identique + `--verify` OK ; rcrack corpus tué en cours → CSV identique | ✅ |
| Reprise sur NFS | Analyse statique (§7.1) : `flock` sur fichier `.lock`, renommages atomiques, création `O_EXCL` — mécanismes adaptés mais **à valider sur NFS réel** (nœud Debian/Slurm) | ⏳ |
| Erreur explicite sur entrée corrompue | Table tronquée → rejet sans modification ; seal altéré → « checksum mismatch » ; checkpoint altéré → rejet ; hash invalide → `invalid_argument` ; ordre d'endpoints → « endpoints out of order » ; charset modifié → message dédié (après correctif) | ✅ |
| Erreur explicite sur mémoire insuffisante | `--memory-limit` sous l'empreinte → message dédié ; dépassement du budget Argon2id → « working set exceeds » ; échec de création de threads → message expliquant le lien piles/limite (après correctif) | ✅ |
| Aucun défaut mémoire/concurrence non expliqué | UBSAN (suite complète), ASAN (charges ciblées 8 threads), TSAN (6 charges 8 threads, 2 algorithmes) : **zéro rapport** | ✅ |

## 2. Vérifications dynamiques exécutées

### 2.1 Build & avertissements
- Build `-O3 -Wall -Wextra` propre. 58 avertissements en baseline (sign-compare, dépréciation OpenSSL des routines legacy MD4/MD5/DES, `-Wreorder`, un `fread` ignoré dans rtdump) → **9 après correctifs** (uniquement catégories bénignes ci-dessus). Aucun avertissement lié à la concurrence.
- **Le Makefile n'injectait pas `CXXFLAGS` à l'édition de liens** — corrigé (bloquait les builds sanitizer).

### 2.2 Suites de tests (baseline **et** après correctifs)
| Suite | Résultat |
|---|---|
| `check-runtime` (tests natifs + black-box, 2 M lignes de corpus) | ✅ |
| `check-argon2id` (les 2 profils : génération, digest, tri, lookup) | ✅ |
| `check-telemetry` (compteurs exacts, snapshots, interruption) | ✅ |
| `check-rtgen` (déterminisme 1/2/4 threads, reprise, budgets) | ✅ |

### 2.3 Sanitizers
- **UBSAN** (`halt_on_error`) : suite `check-runtime` complète propre, baseline et après correctifs.
- **ASAN** : charges ciblées 8 threads (rtgen/rtsort/rcrack × SHA-256 + Argon2id, argon2bench 256 MiB) propres. *Limite documentée : ASAN est incompatible avec `RLIMIT_AS` de 256 MiB imposé par certains tests (`--memory-limit 256`) — l'échec observé est ASAN manquant d'espace d'adressage, pas un défaut du code.*
- **TSAN** (`halt_on_error`) : 6 charges (génération, tri, lookup × 2 algorithmes, 8 threads) sans rapport, baseline et après correctifs.

### 2.4 Matrice de déterminisme (byte-identique)
| Opération | Threads testés | Résultat |
|---|---|---|
| `rtgen` SHA-256 (200 k chaînes, len 50, +coverage) | 1, 2, 4, 8, 16, 32, 64 | ✅ identique (table + les 2 bitmaps) |
| `rtgen` Argon2id 4 MiB (2 k chaînes) | 1, 2, 4, 8, 16 | ✅ identique |
| `rtsort` (200 k records) | 1, 2, 3, 4, 8, 16 | ✅ identique |
| `rcrack --test-plains` (CSV) | 1, 2, 4, 8, 16 | ✅ identique |

### 2.5 Injections de pannes (SIGKILL puis `--resume`)
- `rtgen` Argon2id : tué à 2048/4000 chaînes → reprise **byte-identique** (table + coverage) ✅
- `rtsort` 4 M records, `--memory-limit 128` : tué avec 2 blocs checkpointés → reprise identique, `--verify` OK, état nettoyé ✅
- `rcrack` corpus Argon2id : tué en cours → reprise CSV **identique** ✅
- SIGINT coopératif sur `rcrack -l` (après correctif) : arrêt propre, **exit 130**, aucun batch semi-commité ✅

### 2.6 Benchmarks (WSL, 22 cœurs — tendances, pas des valeurs cibles)
| Charge | t=1 | t=8 | Speedup |
|---|---|---|---|
| `rtgen` SHA-256, 200 k chaînes × len 50 | 4,70 s | 2,49 s | 1,9× |
| `rtgen` Argon2id 4 MiB, 2 k chaînes × len 10 | 63,8 s | 12,1 s | 5,3× |
| `rcrack` Argon2id, corpus 100 | 15,9 s | 4,2 s | 3,8× (peak_lookup 1→8, CPU 17,4 s) |
| `rtsort` 200 k records | 30 ms | 18 ms | workload trop petit pour conclure |

Au-delà de 8 threads, la génération SHA-256 plafonne sur cette machine (création de threads par batch de 1024 chaînes — voir M8) ; l'Argon2id, dominé par le hashing, continue de passer à l'échelle.

## 3. Constats et statut

Légende : 🔴 bloquant · 🟠 sérieux · 🟡 moyen · 🔵 à documenter · ✅ vérifié résolu.
*Sauf mention, « corrigé » renvoie au commit `adfb14c`.*

### Bloquants
| # | Constat | Statut |
|---|---|---|
| B1 | `ParseHash` : écriture sans capacité connue, `sscanf` au retour ignoré | **Corrigé** — validation hex + parité + capacité, parsing sans `sscanf`. Les appelants CLI (`-h`, `-l`, `-f`) pré-valident déjà via `NormalizeHash`/longueurs, donc aucun débordement accessible depuis ces modes n'a pu être établi ; l'API est désormais sûre par construction |
| B2 | `HashToIndex` : prétendu cast `*(uint64*)` (aliasing) | ✅ **Déjà résolu** dans l'arbre audité : `std::memcpy(&prefix, m_Hash, sizeof(prefix))` (`ChainWalkContext.cpp:455`) |
| B3 | `__uint128_t` (extension GCC/Clang) dans `deterministicStart` | 🔵 **Hors périmètre Linux** — documenté : build MSVC cassé par conception, plateforme cible Linux/GCC/Clang uniquement |
| B4 | Revalidation du checkpoint `O(existing × chainLen)` à chaque `--resume` partiel, sans progression visible | **Corrigé partiellement (c)** — affichage de progression ajouté ; la table complète+scellée garde son chemin sans ré-hashage. **Option (b) restante** : checksums par bloc (modèle `rtsort`) pour éviter le re-walk des gros préfixes Argon2id 256 MiB — recommandé si les interruptions de longues générations deviennent fréquentes |
| B5 | Asm inline `divl` x86 à contraintes `"=m"`/`"m"` fragiles dans `IndexToPlain` | **Corrigé** — asm supprimé, boucle portable. Benchmarks avant/après statistiquement identiques (±4 %, dans le bruit WSL) : l'asm n'apportait rien à -O2 |
| B6 | Arrêt coopératif de `rcrack` | **Partiel (§10).** Le dernier lot incomplet peut renvoyer le code générique 1 après interruption. |

### Sérieux
| # | Constat | Statut |
|---|---|---|
| S1 | `GetFileLen` en `unsigned int` (plafond 4 Go) | **Corrigé** — 64 bits (`ftello`), `CMemoryPool::Allocate` aligné |
| S2 | Verrou Windows `_SH_DENYWR` ≠ POSIX `LOCK_EX` | 🔵 Hors périmètre (documenté) |
| S3 | Identité du charset | **Partiel (§10).** Le manifeste v2 détecte un changement après publication. Un changement pendant la génération peut être certifié à tort. |
| S4 | Reconstruction si seul `.coverage.bin` manque | **Partiel (§10).** Une table dont le manifeste exige déjà ce bitmap est rejetée avant sa reconstruction. |
| S5/S6 | `%lu` sur `u_int64_t`/`size_t` | 🔵 UB seulement ILP32/Win64 — OK sur Linux LP64 (documenté) |
| S7 | Compteurs de génération remplis seulement avec `--metrics-json` | **Corrigé** — remplissage inconditionnel (coût négligeable) |
| S8 | `GetAvailPhysMemorySize` 32 bits sur Windows | 🔵 Hors périmètre (documenté) |

### Moyens
| # | Constat | Statut |
|---|---|---|
| M1 | `std::signal` portable vs `sigaction` | 🔵 Documenté — glibc a la sémantique BSD (handler persistant) ; `sigaction` recommandé pour la portabilité |
| M2 | Durabilité des données et de leurs manifestes | **Ouvert (§10).** Les fichiers temporaires de métadonnées sont synchronisés sous Linux. Plusieurs chemins de données et erreurs de synchronisation empêchent de garantir la publication après coupure. |
| M3 | `verifySeal` cherche `"or\n"` naïvement | 🔵 Documenté — seul un nom de fichier contenant un retour ligne (pathologique) peut tricher ; à traiter dans un format v3 si besoin |
| M4 | `HashLM` mute son entrée (padding 7 octets) | 🔵 Documenté — routine legacy, contrat à connaître |
| M5 | `CHashSet` en O(N²) | 🔵 Documenté — borné par la taille de batch du corpus ; à indexer (`unordered_map`) si les batchs dépassent ~100 k lignes |
| M6 | Membres de `CChainWalkContext` non initialisés | **Corrigé** — zéro-init défensif |
| M7 | `GenerateRandomIndex` : `RAND_bytes` non vérifié ; « biaise Bench() » | 🔵 **Partiellement faux** — la fonction est **morte** (jamais appelée ; le bench n'utilise pas RNG) ; vérifier le retour si réactivée |
| M8 | `runWorkers` crée les threads par batch de 1024 | 🔵 Documenté — mesuré négligeable pour l'Argon2id (dominé par le hash) et ~plafonne le SHA-256 au-delà de 8 threads ; pool de threads recommandé si la génération SHA-256 massive devient un objectif |
| M9 | `printf` de debug depuis les workers | **Corrigé** — retiré/`stderr` |
| M10 | `GetStatHashTotal/Found` en `int` | **Corrigé** — `std::uint64_t` |
| M11 | Redimensionner `vShard` au nombre de hashes restants | ❌ **Non corrigé — révoqué** : le nombre de workers doit rester constant pendant tout le run pour que chaque hash garde son cache de marche (invariant de déterminisme). Une tentative d'« optimisation » a été détectée par la suite de tests (compteurs de travail ≠ entre 1 et 4 threads) et révoquée — preuve que la suite verrouille bien cet invariant |
| M12 | Cohérence de snapshot télémétrie (commentaire trompeur) | 🔵 Documenté — lecture multi-champs non atomique ; commentaire à assouplir |
| M13 | `Telemetry::succeeded` non atomique | **Corrigé** — `std::atomic<bool>` |
| M14 | `fwrite`/`fread` : EINTR non filtré | **Corrigé** — boucle de réécriture avec reprise sur EINTR |

### Nouveaux constats issus de la phase dynamique
| # | Constat | Statut |
|---|---|---|
| N1 | `--memory-limit` trop bas → `pthread_create` échoue (EAGAIN) : le budget mémoire n'inclut pas les piles de threads, et l'erreur était un « Resource temporarily unavailable » nu | **Corrigé** — message explicite « thread stacks count against --memory-limit » ; documenter un plancher de limite (≈ 16 MiB + threads × 8 MiB + blocs) |
| N2 | Message trompeur « must use the same Argon2id profile » pour un algorithme de table inconnu en mode corpus | **Corrigé** — conditions séparées, message dédié |
| N3 | Incompatibilité ASAN ↔ tests imposant `RLIMIT_AS` | 🔵 Documenté — contournement : ASAN sur charges sans `--memory-limit` |

### À documenter (déjà vérifiés ou prérequis)
- **D1** C++17 imposé par le Makefile (`-std=c++17`) — documenter explicitement.
- **D2** `fopen(..., "wx")` (C11) — glibc OK ; CRT Windows ancien écraserait silencieusement (hors périmètre).
- **D3** Chemins non-ASCII Windows (hors périmètre) — suffixe ASCII documenté.
- **D4** `runTool` avec `catch (const std::exception&)` **existe** (`RunMetrics.cpp:264`) — ✅ vérifié, pas de `std::terminate` sur exception Argon2id.
- **D5** Résidus `.sort.N/` après SIGKILL d'un rtsort **sans** `--resume` — cleanup manuel documenté ; les runs avec `--resume` nettoient leur état.

## 4. Contrat fonctionnel (décisions de spécification, pas des bugs)

1. **Sel Argon2id fixe** (`MIRAGE-TEST-0001`, `Argon2idProfile.h`) : explicite, versionné dans le sidecar `.argon2`, cohérent avec le corpus synthétique MIRAGE. Conséquence pour la production : les tables ne cassent **que** des condensés produits avec ce sel — incompatible avec des sels par utilisateur (bases réelles). C'est inhérent aux tables arc-en-ciel ; à assumer dans le protocole d'étude temps-mémoire.
2. **Modes mono-thread `-h`/`-l`/`-f`** : la CLI refuse `--threads > 1` (`RainbowCrack.cpp`). Le moteur `CrackEngine` est parallèle et `--test-plains` l'exploite. **Bloquant si le cahier des charges exige le craquage parallèle de listes de hashes en production** — décision de spécification à trancher (l'extension est localisée : suppression de la restriction + validation de `hs` partagé).
3. **Limites de format** : tables ≤ 2 Go (134 217 728 chaînes), réduction sur 64 bits du digest, endianness dépendant (tables non portables big-endian — sans objet sur x86-64).

## 5. Recommandations pour le cluster Debian 13 (i5 / 8 Go, 7 + 1)

1. **Budget mémoire Argon2id** : le profil 256 MiB × threads doit tenir dans 8 Go moins l'empreinte du système : ~24 threads théoriques, ~20 prudents ; le profil 4 MiB permet ~1500 threads (bornés par la CLI à 64). `--memory-limit` doit couvrir `threads × profil` **plus les piles (threads × 8 MiB) et les blocs de tri** (voir N1).
2. **Génération répartie** : pas de support distribué ; sur 7 workers, générer des plages disjointes avec `--start-chain N` + suffixe distinct, puis `rtsort` par machine. Le seed fixe (20261118) garantit des plages déterministes et rejouables.
3. **Interruption propre** : utiliser SIGINT/SIGTERM (exit 128+sig, reprise exacte) plutôt que SIGKILL ; pour `rtsort`, lancer directement avec `--resume` pour bénéficier des checkpoints par bloc.
4. **NFS**. Si les sorties sont calculées sur SSD local, copier dans un emplacement temporaire sur le montage de destination, vérifier et synchroniser les données, puis publier dans ce même montage. Vérifier l’exclusion entre deux clients et la persistance sur le serveur de production. [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html)
5. **Déploiement** : compiler avec `-O3 -std=c++17`, OpenSSL 3 et libargon2 ≥ 20190702 (version 19 verrouillée par `static_assert`). Le Makefile corrigé supporte `CXXFLAGS`/`LDFLAGS` custom.

## 6. Reste-à-faire recommandé (non bloquant pour la prévalidation)

1. Option B4(b) : checksums par bloc pour la reprise des gros préfixes Argon2id.
2. M5 : index `unordered_map` de `CHashSet` si les batchs corpus dépassent ~100 k lignes.
3. M8 : pool de threads pour la génération SHA-256 massive.
4. M3 : délimiteur structurel du seal (format v3).
5. Validation finale sur nœud Debian 13/Slurm : suite complète + scénario NFS (reprise croisée entre machines, verrous, durabilité).

## 7. Notes détaillées

### 7.1 Analyse statique NFS
- Verrous : `flock(LOCK_EX|LOCK_NB)` sur `<table>.lock` (POSIX, relâché à la mort du process) — fiable sur NFSv4, dépendant du serveur sur NFSv2/3 avec `lockd` ancien.
- Publication : renommages atomiques (`rename`, `MoveFileEx` sur Windows) et création exclusive (`wx`/`O_EXCL`) — sémantique POSIX correcte, à valider sur le serveur NFS réel.
- Durabilité : la passe 3 rouvre M2, y compris sur disque local. La qualification NFS doit aussi couvrir le stockage du serveur.
- Chemins : `weakly_canonical`/`equivalent` utilisés pour comparer les chemins — pas d'ambiguïté de montage attendue.

### 7.2 Méthodologie
- Baseline capturée par git avant toute modification (tag `audit-20261210-baseline`) ; correctifs versionnés séparément (tag `audit-20261210-hardened`).
- Toutes les preuves dynamiques ont été exécutées sur la baseline **et** re-exécutées après correctifs.
- Un correctif proposé (M11) a été révoqué après détection par la suite de déterminisme — les tests existants sont un verrou de régression efficace.

## 8. Seconde passe (2026-12-10, commit `989513d`)

Relecture systématique du diff de durcissement + re-vérifications ciblées. **Trois constats trouvés dans mes propres correctifs** — la seconde passe a rempli son rôle.

### Constats de la seconde passe
| # | Constat | Statut |
|---|---|---|
| S2-1 | **UB de format introduit par M10** : `printf("plaintext found: %d of %d", uint64_t, uint64_t)` (`RainbowCrack.cpp:219`). GCC `-Wformat` est aveugle aux types typedefés (`u_int64_t`) — le défaut était invisible au build standard | **Corrigé** — `%" PRIu64` ; build re-vérifié avec `-Wformat=2` : aucun avertissement de format |
| S2-2 | `fsync(fileno(...))` non gardé `#ifndef _WIN32` dans `Corpus.cpp` (incohérence de portabilité avec les autres sites fsync) | **Corrigé** |
| S2-3 | `verifySeal` recalculait l'empreinte complète de la table jusqu'à 3 fois sur le chemin d'erreur et 2 fois pour un seal v1 | **Corrigé** — le seal de la version enregistrée est calculé une seule fois |

### Re-vérifications exécutées (toutes sur le code final)
- **ASAN après correctifs** (le trou de la première passe) : 6 charges 8 threads, 2 algorithmes, argon2bench 256 MiB → **zéro rapport**
- **TSAN du chemin d'arrêt coopératif** (code neuf) : `rcrack -l` + SIGINT → **exit 130** ; corpus + SIGINT → **exit 130**, checkpoint resumable, reprise complète (301 lignes) ; **zéro rapport TSAN**
- **Fenêtre de crash du seal v1→v2** (simulation déterministe de l'état dual `before or after`) : accepté par `rcrack`, **collapsé en seal unique** par `rtgen --resume` ✅
- **Matrice adversariale 10/10** : charset.txt absent, contention de verrou (« cannot lock », exit 1), intégrité tronquée, table vide, hash impair, ligne corpus surdimensionnée, `--argon2-m` < 8×lanes, `--memory-limit` sous l'empreinte, sidecar `.argon2` corrompu, nombre d'enregistrements incohérent — tous rejetés avec une **erreur explicite** et un code de sortie ≠ 0
- **Coût fsync** : tri 64 Mo/8 blocs checkpointés (8 fsyncs) : 1 s vs 1 s sans — **surcoût non mesurable** en résolution sub-seconde sur stockage local ; à surveiller sur NFS (aller-retour serveur par bloc)
- **Batterie complète re-jouée** : 4 suites ✅ · UBSAN ✅ · matrice de déterminisme 1→64 threads ✅ · SIGKILL/`--resume` (rtgen 2048/4000, rtsort 2 blocs, rcrack CSV) ✅

### Leçon de méthode
S2-1 est une régression auto-introduite que ni le build standard ni les suites n'ont attrapée (comportement correct sur x86-64 LP64 par accident d'ABI). Toute passe de durcissement doit inclure : relecture du diff, `-Wformat=2`, et re-exécution des sanitizers **après** les correctifs — désormais tous systématisés ci-dessus.

### Verdict révisé
Inchangé sur le fond : **prévalidation WSL OK**, verdict « prêt pour les campagnes » réservé au nœud Debian 13/Slurm (NFS réel). La seconde passe retire 3 défauts (1 UB réel) et étend la couverture de preuves (ASAN post-correctifs, arrêt coopératif, fenêtre de crash de seal, matrice adversariale).

## 9. Synthèse des risques résiduels

| Risque | Gravité | Condition |
|---|---|---|
| Modes `-h`/`-l`/`-f` mono-thread | Moyenne | Uniquement si le cahier des charges exige le craquage parallèle de listes de hashes (décision de spec, §4.2) |
| Sel Argon2id fixe | Informationnelle | Limitation fonctionnelle assumée (§4.1) |
| Reprise NFS non validée | Moyenne | À valider sur le nœud Debian/Slurm avant les campagnes (§7.1) |
| Re-walk de reprise des gros préfixes Argon2id | Faible | Coût opérationnel sur reprise partielle (B4) |
| Durabilité après coupure de courant, disque local et NFS | Élevée si exigée par la campagne | M2 reste ouvert (§10). |

<a id="troisieme-passe"></a>

## 10. Troisième passe indépendante — 10 décembre 2026

Branche locale `audit/prod-hardening-20261210`, HEAD `a096cb0`, dernier changement de code `989513d`, baseline `948048f`. Arbre propre au début. Aucune tête de ce nom annoncée par `origin` lors du contrôle. Les essais ont utilisé une extraction Git du commit. Aucun test versionné n’a changé depuis la baseline sur cette branche.

### Résultats de cette passe

| Contrôle | Observation |
|---|---|
| Construction | Six exécutables reconstruits avec MSVC x86, dépendances locales et en-tête de compatibilité. WSL a renvoyé `Wsl/E_ACCESSDENIED`. La compilation GCC et les sanitizers des §2 et §8 restent des résultats historiques. |
| Vecteurs et déterminisme | `argon2bench all 1`, `check_argon2id.py`, `check_rtgen.py`, `check_telemetry.py` et `runtime-tests .` réussis. Génération SHA-256, Argon2id 4 Mio et profil personnalisé identiques à 1/2/4 threads. Pour le profil 256 Mio, vecteurs corrects et 1/2/4 travailleurs observés sur le petit jeu de référence. |
| Tri et lecture | Tri déterministe et format binaire validés. Pour le corpus SHA-256 sur deux tables, mêmes lignes et mêmes comptes d’opérations avec 1/2/4 travailleurs. Lecture de 2 millions de lignes synthétiques, reprise à 16 384 lignes. |
| Livraison sur Debian | Les quatre ELF suivis dans `src/` ont le mode Git `100644`. Une extraction ordinaire les livre sans droit d’exécution. Reconstruire au commit retenu et relever architecture et dépendances liées sur Debian. Les vérifications Slurm/NFS et VictoriaMetrics restent à effectuer sur le cluster. |

### Constats et critères de fermeture

| Priorité | Preuve et conséquence pour MIRAGE | Critère de fermeture |
|---|---|---|
| **Haute · plage de génération** | **Reproduit sans déplacer de fichier.** Le suffixe libre `pilot.start3` à la plage par défaut et `pilot` avec `--start-chain 3` désignent le même fichier. Le manifeste v2 omet ce champ. Sur trois chaînes SHA-256, la reprise a déclaré `start_chain=3`, `exit_code=0`, `hashes=0`. Départs conservés `[8,5,2]`, référence de la plage 3 `[9,6,3]`. Une campagne répartie peut comptabiliser deux fois la même plage. `src/RainbowTableGenerate.cpp:365`, `:484`, `src/FileIntegrity.cpp:133`. | Enregistrer et vérifier la plage indépendamment du suffixe. Les deux appels doivent produire des tables distinctes ou un refus explicite. Définir comment vérifier une ancienne table dépourvue de cette information. |
| **Haute · alphabet utilisé par rtgen** | **Reproduit.** Argon2id 4 Mio, 32 chaînes de longueur 24. Inversion de l’alphabet numérique après le premier snapshot de télémétrie. Le manifeste contient l’empreinte du nouvel alphabet. La reprise accepte la table avec zéro hash. Empreinte SHA-256 de la table acceptée `aa7db377bbb76a2df87a95713f3f522da853296db610e956f66a215666635ffc`, contre `e138470ded00a034d839d5f46d29bcc4387ae0fa6b2301e51482b954fc9c14e1` pour une génération neuve sous le nouvel alphabet. `src/RainbowTableGenerate.cpp:322`, `:762`, `src/FileIntegrity.cpp:117`. | Lier le manifeste aux octets effectivement chargés avant le premier enregistrement. Un changement pendant le calcul doit être détecté ou laisser un manifeste identifiant l’alphabet initial. Tester également une reprise partielle. |
| **Haute si la survie à une coupure est exigée · M2** | **Lecture du chemin Linux.** La table est fermée puis scellée sans synchronisation de son descripteur (`src/RainbowTableGenerate.cpp:704`, `:762`). Le tri ferme ses blocs avant publication de leur somme et renomme le résultat sans synchroniser ses données (`src/RainbowTableSort.cpp:203`, `:246`). Pour un nom relatif simple, le chemin du parent est vide. Les erreurs d’ouverture et de synchronisation du répertoire sont ignorées (`src/FileIntegrity.cpp:68`). Le corpus ignore aussi l’échec du `fsync` du CSV avant publication du checkpoint (`src/Corpus.cpp:59`). | Synchroniser les données avant le manifeste, traiter le parent vide comme `.` et propager les erreurs. Vérifier qu’un échec empêche de déclarer la publication réussie. Qualifier la coupure sur un stockage d’essai représentatif si cette garantie est requise. [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html) |
| **Moyenne · premier checkpoint** | **États de disque reconstitués.** Un répertoire `.rtsort-state` créé mais sans `source` donne `invalid manifest` à la reprise. Un CSV créé mais encore vide, sans `.state`, est refusé avec et sans `--resume`. Ces états correspondent à l’ordre des opérations des constructeurs (`src/RainbowTableSort.cpp:53`, `src/Corpus.cpp:96`). | Interrompre entre la création et la première publication. La reprise doit aboutir au témoin ou permettre une récupération explicite qui préserve les données préexistantes. |
| **Moyenne · arrêt du dernier lot de rcrack** | **Reproduit sur Windows.** Même corpus de 64 lignes et même signal `CTRL_BREAK`. Taille de lot 64, code 149. Taille 65, code 1 avec `interrupted by signal`. Les deux CSV repris sont identiques au témoin. Seul l’appel du lot plein traduit l’exception en `128+signal` (`src/Corpus.cpp:178`, `:184`, `src/RainbowCrack.cpp:264`). | Sur Debian, interrompre pendant le traitement d’un lot plein puis du dernier lot incomplet. Exiger 143 pour SIGTERM dans les deux cas et comparer les CSV après reprise. |
| **Moyenne · couverture S4** | **Reproduit.** Sur une table SHA-256 scellée avec ses deux bitmaps, la perte du seul `.coverage.bin` donne `table or sidecar checksum mismatch`, code 1. La vérification complète du manifeste précède la branche de reconstruction (`src/RainbowTableGenerate.cpp:418`). Le rejet protège l’intégrité mais laisse la couverture indisponible. | Documenter le refus et la restauration attendue, ou reconstruire après vérification des entrées puis comparer le bitmap reconstruit à l’empreinte attendue. |

Avant le feu vert, fermer les deux cas de fausse acceptation, qualifier la reprise et expliciter le contrat de durabilité retenu. Sur le montage réel, lancer un écrivain sur le nœud A, vérifier le refus d’un second écrivain sur B, interrompre A puis reprendre depuis B. Comparer table, bitmaps et CSV au témoin ininterrompu. Consigner commit, nœuds, options de montage, codes de sortie et empreintes.

### Commandes de construction, de test et de suivi

**Compilation et suites.** Depuis le dépôt contenant `a096cb0`, sous Bash sur Debian. Les commandes construisent dans une extraction temporaire et conservent les journaux. Pour essayer les fixtures sur NFS, définir `MIRAGE_TEST_ROOT` sur un répertoire de test partagé avant l’exécution. `findmnt` indique le stockage effectivement exercé.

```bash
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
rev=$(git -C "$repo" rev-parse 'a096cb0^{commit}')
audit_dir=$(mktemp -d "${MIRAGE_TEST_ROOT:-/tmp}/mirage-audit.XXXXXXXX")
printf 'Révision %s\nJournaux %s\n' "$rev" "$audit_dir"
git -C "$repo" archive "$rev" src tests | tar -xf - -C "$audit_dir"
export TMPDIR="$audit_dir/fixtures"
mkdir "$TMPDIR"
findmnt -T "$TMPDIR" -o TARGET,SOURCE,FSTYPE,OPTIONS
cd "$audit_dir"
make -C src clean
make -C src -j4 CXXFLAGS='-std=c++17 -O3 -pthread -Wall -Wextra -Wformat=2' all runtime-tests 2>&1 | tee build.log
file src/{rtgen,rtsort,rcrack,rtdump}
ldd src/rtgen
dpkg-query -W libssl-dev libargon2-dev
make -C src check-rtgen check-argon2id check-runtime 2>&1 | tee tests.log
```

**Contrôle de la plage de génération.** Ce petit cas de trois chaînes reproduit la fausse acceptation sur la version auditée. Il conserve les deux tables pour comparaison. Le résultat attendu après correction est un refus explicite de la collision ou une plage 3 identique à sa référence.

```bash
case_dir=$(mktemp -d "$TMPDIR/plage.XXXXXXXX")
mkdir "$case_dir/reference"
cp src/charset.txt "$case_dir/"
cp src/charset.txt "$case_dir/reference/"
(
    cd "$case_dir"
    gen="$audit_dir/src/rtgen"
    opts=(sha256 numeric 1 1 0 2 3)
    "$gen" "${opts[@]}" pilot.start3
    "$gen" "${opts[@]}" pilot --start-chain 3 --resume --metrics-json reprise.json
    (cd reference && "$gen" "${opts[@]}" pilot --start-chain 3)
    sha256sum ./*.rt reference/*.rt
    cmp ./*.rt reference/*.rt
)
```

Sur `a096cb0`, `cmp` termine avec le code 1. Lancer ce contrôle dans un terminal séparé si `set -e` est actif et que l’on souhaite poursuivre les autres vérifications.

**Sanitizers.** Depuis le même environnement Bash, construire chaque variante dans son propre répertoire. Ces deux scripts exercent les profils Argon2id et la télémétrie sans imposer de limite d’espace d’adressage incompatible avec ASAN. Ils complètent les autres suites. Les commandes Linux de cette section restent à exécuter sur le nœud.

```bash
for san in address,undefined thread; do
    inst=$(mktemp -d "$audit_dir/san-${san//,/-}.XXXXXXXX")
    git -C "$repo" archive "$rev" src tests | tar -xf - -C "$inst"
    make -C "$inst/src" clean
    make -C "$inst/src" -j4 CXXFLAGS="-std=c++17 -O1 -g -pthread -fno-omit-frame-pointer -fsanitize=$san" all 2>&1 | tee "$inst/build.log"
    export ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 TSAN_OPTIONS=halt_on_error=1
    python3 "$inst/tests/check_telemetry.py" "$inst/src" 2>&1 | tee "$inst/telemetry.log"
    python3 "$inst/tests/check_argon2id.py" "$inst/src" 2>&1 | tee "$inst/argon2id.log"
done
```

**Suivi en direct d’un job existant.** Renseigner `JOB_ID`, le chemin `JOB_LOG` et le chemin `METRICS_FILE` passé à `rtgen --metrics-file`. Ouvrir `tail` et `watch` dans deux terminaux. L’option `--metrics-interval 5` publie toutes les cinq secondes, `--metrics-per-thread` ajoute les compteurs individuels. `--metrics-json` fournit le bilan final.

```bash
squeue -j "$JOB_ID"
tail -F -- "$JOB_LOG"
watch -n 2 -x grep -E '^mirage_(chains_written_total|chains_resumed|chains_target|run_active|run_success)\{' "$METRICS_FILE"
sacct -j "$JOB_ID" --format=JobID,State,ExitCode,Elapsed,AllocCPUS,MaxRSS
```

Après la dernière collecte VictoriaMetrics, utiliser les labels réels du job. `START_EPOCH` est en secondes Unix et doit précéder le début de la génération. Le contrôle se lance depuis la racine du dépôt ou de l’extraction.

```bash
python3 tests/check_victoriametrics.py --url "$VM_URL" --campaign "$CAMPAIGN_ID" \
  --job "$JOB_ID" --algorithm "$ALGORITHM" --workers "$WORKERS" --start "$START_EPOCH"
```
<a id="quatrieme-passe"></a>

## 11. Quatrième passe — fermeture des deux fausses acceptations (10 décembre 2026)

Commit `8068409`, tag `audit-20261210-fourth-pass`. Les deux cas bloquants de la §10 sont corrigés ; chaque cas a un test automatique qui échoue sur `62ee510` et passe après correction, sur une table complète comme sur une reprise partielle.

### Correctifs
| Cas | Mécanisme |
|---|---|
| Mauvaise plage | `rcng-params-v1` (`<table>.params`) enregistre la plage et l'empreinte de l'alphabet chargé **avant la première écriture** ; toute reprise dont la plage demandée diffère est refusée explicitement. Sur le chemin « table complète et scellée », `mirage::verifyStarts` valide en plus chaque départ d'enregistrement contre l'image déterministe de la plage (vérité terrain, indépendante du suffixe). `mirage::deterministicStart` et le seed sont centralisés dans `FileIntegrity` |
| Mauvais alphabet | L'empreinte est celle des **octets du charset chargés au démarrage** (`CChainWalkContext::GetPlainCharsetFingerprint`), plus une relecture de `charset.txt` au scellement. Le seal **v3** enregistre `start=` et `charset=` ; `verifySeal` compare l'alphabet enregistré à celui chargé par le lecteur. Une inversion de l'alphabet pendant un job est donc refusée à la reprise, complète ou partielle, de façon déterministe |

Compatibilité : les seals v1 et v2 continuent d'être vérifiés ; une table historique (sans `.params`) reprise avec succès voit son identité persistée pour les reprises suivantes.

### Tests automatiques (`tests/RuntimeTests.cpp`, `generationIdentity`)
- **Plage** : `pilot.start3` (plage 0, départs `[8,5,2]`) repris en plage 3 → refus explicite ; référence plage 3 = départs `[9,6,3]` ; préfixe partiel (2 enregistrements, seal retiré, `.params` conservé) → refus.
- **Alphabet** : génération Argon2id 48×24 lancée, inversion de `charset.txt` pendant le calcul (sentinelle `--metrics-file`), reprise → refus ; variante partielle → refus.

Sur `62ee510`, la suite échoue avec `FAIL: unexpected exit 0 for rtgen sha256 numeric 1 1 0 2 3 pilot --start-chain 3 --resume` ; sur `8068409` elle passe (« OK generation identity: range collision and alphabet change refused, complete and partial »).

### Re-vérifications (toutes sur `8068409`)
4 suites ✅ · UBSAN (suite complète) ✅ · TSAN et ASAN (charges 8 threads, 2 algorithmes) ✅ · matrice de déterminisme 1→64 threads ✅ · SIGKILL/`--resume` (rtgen 2048/4000, rtsort 2 blocs checkpointés, rcrack CSV) ✅ · matrice adversariale 10/10 ✅.

### Reste avant les campagnes
Reprise entre deux nœuds Debian sur le NFS réel (cf. §10) et qualification de la garantie après coupure de courant (M2). Premier checkpoint, dernier lot incomplet de `rcrack` et restauration du bitmap : toujours suivis en §10.
