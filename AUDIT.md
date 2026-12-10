# Audit production — RainbowCrack-NG Extended

**Objet** : préparation à l'utilisation en production (cluster Debian 13, machines i5/8 Go RAM, 7 workers + 1 master) pour une étude temps-mémoire sur chaînes cryptographiques de tables arc-en-ciel SHA-256 vs Argon2id, avec multi-threading sur la **génération** (`rtgen`), le **tri** (`rtsort`) et le **craquage** (`rcrack`).

| | |
|---|---|
| Date | 2026-12-10 |
| Périmètre | Arbre de travail de `feature/argon2id-bench` (état capturé avant audit) |
| Plateforme audité | WSL2 / Ubuntu (GCC 15.2, OpenSSL 3, libargon2) — **prévalidation** |
| Plateforme cible | Debian 13, Linux x86-64 |
| Références de versionnage | baseline `948048f` (tag `audit-20261210-baseline`) · correctifs `adfb14c` (tag `audit-20261210-hardened`) · seconde passe `989513d` (tag `audit-20261210-second-pass`) sur la branche `audit/prod-hardening-20261210` |

## Verdict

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
| B6 | `rcrack` sans coopération SIGINT/SIGTERM (cracking multi-heures tué net, stats perdues) | **Corrigé** — drapeau atomique posé par le handler, consulté entre tables et entre positions dans les workers ; exit `128+sig` ; en mode corpus, un batch interrompu n'est jamais commité (rejouable au `--resume`) |

### Sérieux
| # | Constat | Statut |
|---|---|---|
| S1 | `GetFileLen` en `unsigned int` (plafond 4 Go) | **Corrigé** — 64 bits (`ftello`), `CMemoryPool::Allocate` aligné |
| S2 | Verrou Windows `_SH_DENYWR` ≠ POSIX `LOCK_EX` | 🔵 Hors périmètre (documenté) |
| S3 | `charset.txt` non verrouillé par le seal : changement de charset entre sessions → corruption sémantique silencieuse | **Corrigé** — seal **v2** avec empreinte du charset ; seals v1 toujours acceptés (rétro-compatibilité vérifiée) ; message d'erreur dédié « charset.txt differs from the sealed charset » |
| S4 | Replay de couverture non déclenché si seul `.coverage.bin` manque | **Corrigé** |
| S5/S6 | `%lu` sur `u_int64_t`/`size_t` | 🔵 UB seulement ILP32/Win64 — OK sur Linux LP64 (documenté) |
| S7 | Compteurs de génération remplis seulement avec `--metrics-json` | **Corrigé** — remplissage inconditionnel (coût négligeable) |
| S8 | `GetAvailPhysMemorySize` 32 bits sur Windows | 🔵 Hors périmètre (documenté) |

### Moyens
| # | Constat | Statut |
|---|---|---|
| M1 | `std::signal` portable vs `sigaction` | 🔵 Documenté — glibc a la sémantique BSD (handler persistant) ; `sigaction` recommandé pour la portabilité |
| M2 | Pas de `fsync` avant publication des checksums | **Corrigé** — `fsync` des fichiers de données avant publication + `fsync` du répertoire parent après renommage ; résultats corpus fsyncés avant checkpoint. Garantie = crash-safety (SIGKILL) **et** coupure de courant sur stockage local ; sous NFS, la durabilité dépend du commit serveur (voir §7.1) |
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
4. **NFS** : partager les tables en lecture seule depuis le master ; écrire les sorties sur disque local puis publier (renommages atomiques). Valider sur le nœud réel : `flock` sur NFS dépend du serveur (NFSv4 ok, montages anciens à tester), et la durabilité des `fsync`/renommages exige le commit serveur.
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
- Durabilité : `fsync` locaux effectués (après correctif M2) ; sur NFS, la garantie après coupure dépend du commit du serveur — non testable en WSL.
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
| Durabilité après coupure de courant sur NFS | Faible-Moyenne | Sel la garantie du stockage de production (§7.1) |
