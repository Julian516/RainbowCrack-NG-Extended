# Déployer la télémétrie de rtgen sur MIRAGE

Chaque processus `rtgen` publie un fichier `metrics.prom` dans son répertoire de worker sur NFS. Une seule instance Alloy, sur le contrôleur, lit ces fichiers et transmet les échantillons à VictoriaMetrics. L’export est désactivé par défaut.

## 1. Reconstruire et tester sur le contrôleur

Depuis la copie du dépôt qui contient `src/Telemetry.cpp` et `tests/check_telemetry.py`, avec les dépendances de compilation du projet et Python 3.9 ou ultérieur.

```bash
cd ~/RainbowCrack-NG-Extended
make -B -C src -j4 all && make -C src check-telemetry
```

Le test utilise un répertoire temporaire. Il vérifie notamment qu’une écriture de table en échec peut donner trois chaînes terminées, zéro écrite et un état final en échec. Il vérifie aussi la reprise après un enregistrement partiel et la publication de hashes avant la fin d’une chaîne Argon2id.

Après réussite des tests, installer le binaire au chemin consommé par le lanceur. Cette commande prépare le nouveau fichier dans le répertoire de destination et le renomme en une opération. Les processus déjà lancés continuent d’utiliser leur ancien exécutable. Exécuter avec un compte qui peut écrire dans `/srv/cluster/mirage/bin`, ici `mirage`. La redirection d’entrée fait lire le binaire compilé par le compte de connexion.

```bash
sudo -u mirage sh -eu -c '
  dst=/srv/cluster/mirage/bin/rtgen
  tmp=$(mktemp "${dst}.XXXXXXXX")
  cleanup() { rm -f -- "$tmp"; }
  trap cleanup EXIT
  cat > "$tmp"
  chmod --reference="$dst" "$tmp"
  mv -fT -- "$tmp" "$dst"
' < src/rtgen
```

## 2. Activer les métriques dans le worker Slurm

Créer une fois `/srv/cluster/results/metrics-active` sur le partage NFS. Le compte `mirage` doit pouvoir y créer des liens. Le compte du service Alloy doit pouvoir lister ce répertoire, traverser les répertoires des campagnes et lire les fichiers publiés. Vérifier les droits avec l’identité effective du service.

Dans `/srv/cluster/mirage/scripts/rainbow.sbatch`, placer ces lignes **dans le corps exécuté par chaque tâche de `srun`**, après la création de son répertoire. C’est à cet endroit que `SLURM_PROCID` désigne le rang du worker.

```bash
metrics_file="$MIRAGE_JOB_DIR/worker-$SLURM_PROCID/metrics.prom"
active_link="/srv/cluster/results/metrics-active/${SLURM_JOB_ID}-${SLURM_PROCID}.prom"
ln -sfn -- "$metrics_file" "$active_link" || echo "Échec du lien Alloy : $active_link" >&2
```

Ajouter ces arguments à l’appel `rtgen` existant du même worker, avant la redirection vers `rtgen.log`.

```text
--metrics-file "$metrics_file" --metrics-per-thread
```

L’intervalle par défaut est de cinq secondes. `--metrics-interval N` accepte un nombre entier positif de secondes. `--metrics-per-thread` ajoute cinq séries par thread. Omettre cette option pour conserver uniquement les totaux du rang. Hors Slurm, `--metrics-file metrics.prom` suffit.

| Identifiant | Valeur publiée |
|---|---|
| `campaign_id` | `MIRAGE_CAMPAIGN_ID` si renseigné, sinon nom du répertoire `MIRAGE_JOB_DIR`, puis `job-<SLURM_JOB_ID>`, puis identifiant local |
| `job_id`, `rank`, `node` | `SLURM_JOB_ID`, `SLURM_PROCID`, `SLURMD_NODENAME`. Hors Slurm, job vide, rang 0 et nom d’hôte du système |
| `algorithm`, `mirage_threads`, `mirage_chain_length`, `mirage_chains_target` | Paramètres effectivement utilisés par le moteur |
| `mirage_slurm_cpus_per_task` | Allocation déclarée par `SLURM_CPUS_PER_TASK`, si renseignée |
| `thread` | Numéro logique du thread, conservé d’un lot au suivant |

## 3. Raccorder Alloy

Intégrer le [fragment Alloy](rtgen.alloy) dans `/etc/alloy/config.alloy` sur le contrôleur. Si le service possède déjà un composant `prometheus.remote_write` pour VictoriaMetrics, faire pointer la règle `prometheus.relabel` vers son receiver et omettre le bloc remote-write du fragment. Le fragment complet utilise `http://127.0.0.1:8428/api/v1/write` pour une installation VictoriaMetrics single-node sur le contrôleur.

```bash
sudo alloy validate /etc/alloy/config.alloy && sudo systemctl reload alloy
```

Le collecteur lit les liens `*.prom` du répertoire actif. Chaque lien pointe vers le nom final du fichier du worker et reste valable après son remplacement atomique. Une fois la première publication de chaque worker effectuée, `node_textfile_scrape_error{job="mirage-rtgen"}` doit valoir 0 et `up{job="mirage-rtgen"}` doit valoir 1. [Collecteur textfile](https://grafana.com/docs/alloy/latest/reference/components/prometheus/prometheus.exporter.unix/) · [Validation Alloy](https://grafana.com/docs/alloy/latest/reference/cli/validate/) · [Remote write VictoriaMetrics](https://docs.victoriametrics.com/victoriametrics/integrations/prometheus/)

## 4. Valider les sept indicateurs

Sur le contrôleur, relever `start_epoch=$(date +%s)` avant le début de la génération. Choisir un job assez long pour observer plusieurs collectes et des chaînes terminées. Après la fin du calcul et la collecte de son dernier instantané, lancer le contrôle depuis le dépôt. Dans une session de connexion, renseigner le répertoire de la campagne, l’algorithme et le nombre de rangs de ce job.

```bash
read -r -p "Répertoire absolu de la campagne : " campaign_dir
read -r -p "Algorithme : " algorithm
read -r -p "Nombre de rangs : " workers
job_id=$(cat "$campaign_dir/slurm-job-id")
campaign_id=$(basename "$campaign_dir")
python3 tests/check_victoriametrics.py --campaign "$campaign_id" --job "$job_id" \
  --algorithm "$algorithm" --workers "$workers" --start "$start_epoch"
```

Si le job définit explicitement `MIRAGE_CAMPAIGN_ID`, utiliser cette valeur pour `campaign_id`. Pour afficher les sept expressions complètes, remplacer `--start "$start_epoch"` par `--print-queries`. Pour rejouer une vérification ultérieure, spécifier aussi `--end` avec un instant Unix situé après le dernier échantillon de génération et avant le retrait des liens.

| Indicateur | Calcul sur les rangs de la campagne et du job sélectionnés |
|---|---|
| Débit de hachage | Somme des débits de hash sur une minute, calculés par rang |
| Hashes | Somme des compteurs de hash des invocations courantes |
| Débit de génération | Somme des débits de chaînes terminées sur une minute |
| Chaînes terminées | Somme des chaînes reprises et nouvellement terminées |
| Progression | Chaînes terminées divisées par la somme des objectifs |
| Temps écoulé | Maximum des chronomètres des rangs |
| Temps restant | Chaînes restantes divisées par le débit récent. Une estimation apparaît dès que le débit est positif |

Le filtre `thread=""` conserve le total de chaque rang et évite le double comptage avec le détail par thread. Le vérificateur contrôle tous les rangs attendus, la cohérence des compteurs finaux et la présence de mesures historiques. Après validation, retirer uniquement les liens actifs de ce job. Les fichiers restent dans les répertoires des workers et les échantillons dans VictoriaMetrics pendant la durée de rétention.

## Lire une interruption ou une reprise

`mirage_chains_completed_total` compte les endpoints calculés. `mirage_chains_written_total` compte les enregistrements complets acceptés par l’écriture sans tampon utilisateur. Cette confirmation n’implique pas de `fsync` sur le stockage distant. La jauge `mirage_chains_resumed` compte les enregistrements complets repris au démarrage. Sur un rang terminé avec succès, `resumed + written = target` et `hashes = reductions = completed × (chain_length − 1)`.

Les compteurs de hash, de réduction et de durée repartent de zéro à chaque invocation. `mirage_hash_duration_seconds_total` additionne les durées des appels de hash sur tous les threads. Elle peut dépasser le temps mural quand plusieurs threads travaillent simultanément.

Avec l’export actif, SIGINT et SIGTERM déclenchent un dernier instantané avec `run_active=0`. L’écrivain conserve le préfixe contigu de chaînes complètes. Les chaînes calculées au-delà d’un trou devront être recalculées. Le mode `--coverage` exige une table vide parce que ses bitmaps intermédiaires résident en mémoire.

Après un SIGKILL ou une perte du nœud, le dernier fichier peut encore indiquer `run_active=1`. À l’intervalle par défaut, cette requête signale un fichier encore collecté dont la publication est figée depuis plus de vingt secondes.

```promql
(time() - mirage_snapshot_timestamp_seconds > 20) and (mirage_run_active == 1)
```
