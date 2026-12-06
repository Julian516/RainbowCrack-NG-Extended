# Télémétrie native de rtgen

Chaque processus publie son instantané Prometheus dans le fichier indiqué par `--metrics-file`. Le fichier est remplacé par renommage au démarrage, toutes les cinq secondes par défaut et à l’arrêt. Choisir un chemin distinct par processus. Le générateur fonctionne aussi sans collecteur.

## Compiler et vérifier

```bash
make -C src -j4 all
make -C src check-runtime check-telemetry
```

Le test de télémétrie vérifie les compteurs lors d’une écriture en échec, la reprise après un enregistrement partiel et la publication pendant une chaîne longue.

## Publier les instantanés

Depuis un répertoire contenant `charset.txt`, ajouter les options suivantes à la commande de génération.

```text
--metrics-file metrics.prom --metrics-interval 5 --metrics-per-thread
```

Le fichier contient les compteurs de hash, réductions, chaînes démarrées, terminées et écrites. Le détail facultatif par thread permet de repérer un écart de débit. Les labels de l’instantané identifient la campagne, le processus, le nœud et l’algorithme. En local, le générateur fournit un identifiant de campagne et le nom de la machine.

Pour un répertoire partagé, exposer au collecteur un lien `*.prom` par processus vers le chemin final de son fichier. Le compte du collecteur doit pouvoir traverser les répertoires et lire la cible. Retirer le lien après la dernière collecte.

## Raccorder Alloy

Intégrer le [fragment Alloy](rtgen.alloy) dans `/etc/alloy/config.alloy` sur le contrôleur. Si le service possède déjà un composant `prometheus.remote_write` pour VictoriaMetrics, faire pointer la règle `prometheus.relabel` vers son receiver et omettre le bloc remote-write du fragment. Le fragment complet utilise `http://127.0.0.1:8428/api/v1/write` pour une installation VictoriaMetrics single-node sur le contrôleur.

```bash
sudo alloy validate /etc/alloy/config.alloy && sudo systemctl reload alloy
```

Le collecteur lit les liens `*.prom` du répertoire actif. Chaque lien pointe vers le nom final du fichier du worker et reste valable après son remplacement atomique. Une fois la première publication de chaque worker effectuée, `node_textfile_scrape_error{job="rtgen"}` doit valoir 0 et `up{job="rtgen"}` doit valoir 1. [Collecteur textfile](https://grafana.com/docs/alloy/latest/reference/components/prometheus/prometheus.exporter.unix/) · [Validation Alloy](https://grafana.com/docs/alloy/latest/reference/cli/validate/) · [Remote write VictoriaMetrics](https://docs.victoriametrics.com/victoriametrics/integrations/prometheus/)

## Valider les sept indicateurs

Le vérificateur utilise les valeurs `campaign_id`, `job_id` et `algorithm` publiées. Lui fournir le nombre de processus attendu et l’instant Unix de début de génération. L’option `--print-queries` affiche les expressions pour l’exploration interactive.

```bash
python3 tests/check_victoriametrics.py --campaign "$campaign_id" --job "$job_id" \
  --algorithm "$algorithm" --workers "$workers" --start "$start_epoch"
```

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

Les séries se distinguent par les suffixes `chains_completed_total` pour les endpoints calculés et `chains_written_total` pour les enregistrements acceptés par l’écriture. La jauge `chains_resumed` indique le préfixe repris. Sur un processus terminé avec succès, `resumed + written = target` et `hashes = reductions = completed × (chain_length − 1)`. Les compteurs du processus repartent de zéro à chaque invocation. La durée cumulée des appels de hash peut dépasser le temps mural quand plusieurs threads travaillent simultanément.

SIGINT et SIGTERM déclenchent un dernier instantané. Le générateur garde un préfixe contigu d’enregistrements complets. Avec `--resume --coverage`, il rejoue ce préfixe pour vérifier les indices et reconstruire les bitmaps. Après un arrêt forcé, un instantané actif dont l’horodatage cesse de progresser indique une publication interrompue.
