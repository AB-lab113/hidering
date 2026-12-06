# Synchronisation en arrière-plan d'un wallet BQ — secrets post-quantiques

**Date :** 6 décembre 2026
**Portée :** wallet seulement (`wallet2`), aucun changement de consensus ni de format de fichier.
Concerne les wallets qui ont des clés BQ (HFv16, jamais activé) ; le point 3 concerne aussi les
wallets classiques.
**Statut : ✅ CORRIGÉ** (ce commit, local, non poussé).
**Origine :** demande d'Ab du 5 déc. 2026, après le correctif des fichiers watch-only
(décision A, commit `e6bfdc198`).

## 1. Les trois défauts corrigés

La synchronisation en arrière-plan sert à laisser un wallet se synchroniser sans qu'il garde
de quoi dépenser. `start_background_sync` efface la clé de dépense de la mémoire ;
`stop_background_sync` la relit dans le fichier de clés avec le mot de passe.

**1. Les secrets post-quantiques restaient en mémoire.** La racine PQ et les clés secrètes
ML-KEM et ML-DSA n'étaient pas effacées. Or elles forment la deuxième moitié de l'autorisation
d'une dépense BQ, et la dernière barrière face à un attaquant quantique (spec 2e §3.3).

**2. Les clés post-quantiques étaient abîmées à l'arrêt** (mode par défaut, clés chiffrées en
mémoire).

- À l'arrêt, le wallet remet la clé de dépense en clair puis rechiffre **toutes** les clés
  secrètes.
- Les clés BQ, elles, étaient restées chiffrées : ce second chiffrement les remettait en clair,
  alors que le wallet les croyait chiffrées. Le déchiffrement suivant, celui d'une dépense par
  exemple, les abîmait.
- Mesuré par le test sur l'ancien code : après l'arrêt, la racine PQ en mémoire n'est plus la
  bonne.
- Le fichier sur le disque restait correct tant que le wallet ne le réécrivait pas. Une
  réécriture à ce moment-là y aurait enregistré les clés abîmées.

**3. Le fichier de clés pouvait être réécrit pendant la synchro (hérité de Monero).**

- `store_to` vers un autre chemin, ou avec `force_rewrite_keys`, écrivait le fichier de clés
  alors que la clé de dépense (et désormais les secrets BQ) n'était pas en mémoire.
- Mesuré par le test sur l'ancien code : le fichier est réécrit sans la clé de dépense, puis
  `stop_background_sync` échoue (« invalid password ») et le wallet reste bloqué.
- Aucune commande courante du wallet CLI ou RPC ne le déclenche (« save » réécrit le cache, pas
  les clés). C'est accessible par l'API.

## 2. Correction

- **Au démarrage** (`start_background_sync`) : `forget_pq_keys()` efface la racine et les clés
  ML-KEM / ML-DSA, en même temps que la clé de dépense. L'adresse (données publiques) est gardée
  de côté pour vérifier la restauration.
- **À l'arrêt** (`stop_background_sync`) :
  - la racine est relue dans le fichier de clés, par la même lecture que la clé de dépense
    (`verify_password`, nouveau paramètre facultatif `pq_root_out`) ;
  - les clés sont reconstruites à partir de la racine (`generate_pq_keys`, comme à la création),
    **en clair**, avant le rechiffrement : toutes les clés sont alors dans le même état ;
  - l'adresse BQ obtenue doit être identique à celle d'avant, sinon tout est refusé ;
  - si la racine ne peut pas être relue, l'arrêt est refusé avant tout changement, et le wallet
    reste en synchro.
- **Sans fichier de clés** : un wallet BQ refuse la synchro en arrière-plan
  (`setup_background_sync` et `start_background_sync`), car rien ne permettrait de relire ses
  clés BQ.
- **`store_to`** refuse de réécrire le fichier de clés pendant une synchro en arrière-plan.
  Seul le cache peut être enregistré.

Pendant la synchro, le wallet n'affiche plus d'adresse BQ, seulement l'adresse B... ; tout
revient à l'arrêt.

## 3. Test `pq_bgsync_test` (nouveau, lié au wallet) : 7 contrôles

Pour les 2 types de synchro (mot de passe du wallet ou mot de passe dédié) et les 2 modes
mémoire (clés chiffrées en mémoire, mode par défaut ; mode `unattended`), soit 4 contrôles :

- pendant la synchro : aucun secret BQ en mémoire ;
- après l'arrêt, deux fois de suite : la racine, les clés secrètes ML-KEM et ML-DSA, la clé de
  dépense et l'adresse BQ sont identiques à l'original (comparées après déchiffrement avec le mot
  de passe, comme le ferait une dépense) ;
- fichier de clés réécrit après la synchro, puis relu : secrets identiques.

Plus 3 contrôles :

- wallet BQ sans fichier de clés : synchro refusée, clés BQ gardées ;
- réécriture du fichier de clés pendant la synchro : refusée (réécriture forcée et changement de
  chemin), fichier inchangé, arrêt normal ensuite ;
- contrôle final de l'ensemble (`RESULT: PASS`).

**Sur l'ancien code, ce test échoue** :

- les secrets sont en mémoire dans les 4 configurations ;
- la racine est fausse après l'arrêt dans les 2 configurations chiffrées ;
- un wallet sans fichier accepte la synchro ;
- le fichier de clés est réécrit sans la clé de dépense, et l'arrêt échoue.

**Après correction** :

- 17 tests autonomes sur 17 ;
- tests unitaires inchangés (1 239 réussis ; les 5 échecs sont les tests DNS sans Internet),
  dont les tests de synchro en arrière-plan de Monero (`wallet_storage`) ;
- regtest de bout en bout, cas a et h : 54 contrôles, tous comme attendu.

Non lancés : les tests fonctionnels Python de Monero (`tests/functional_tests/transfer.py`, qui
couvrent la synchro en arrière-plan d'un wallet classique). Ils ne réécrivent pas le fichier de
clés pendant une synchro.

## 4. Constat suivant, non corrigé ici (à trancher)

**Un paiement BQ reçu pendant une synchro en arrière-plan n'est pas vu** (lu dans le code, pas
encore démontré par un test).

- La détection BQ s'arrête dès que `m_background_syncing` est vrai :
  `is_pq_output_candidate`, `pq_tags_match_any` et `confirm_pq_output`.
- La synchro ne garde donc pas la transaction pour la rejouer à l'arrêt : seules les sorties
  classiques et les dépenses connues sont gardées.
- Le wallet a pourtant avancé sur ces blocs. Le paiement reste invisible jusqu'à un
  `rescan_bc`.
- C'est antérieur à ce correctif et ce n'est pas une perte de fonds (la sortie reste sur la
  chaîne).
- Piste : pendant la synchro, garder pour l'arrêt toute transaction dont les étiquettes BQ
  correspondent à une sous-adresse du wallet. Ce filtre (`pq_tags_match_any`) n'utilise que la
  clé de vue, qui reste en mémoire pendant la synchro ; la confirmation, qui demande les secrets
  BQ, se ferait au rejeu après l'arrêt.
