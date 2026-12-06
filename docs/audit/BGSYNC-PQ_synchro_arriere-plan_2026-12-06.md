# Synchronisation en arrière-plan d'un wallet BQ — secrets post-quantiques

**Date :** 6 décembre 2026
**Portée :** wallet seulement (`wallet2`), aucun changement de consensus. Un seul ajout de
format : le champ facultatif `bq_background_replay` dans le fichier de clés d'arrière-plan (§4.2),
ignoré par les versions précédentes. Concerne les wallets qui ont des clés BQ (HFv16, jamais
activé) ; le point 3 concerne aussi les wallets classiques.
**Statut : ✅ CORRIGÉ** (§1–3 : commit `7c35516c4` ; §4 : commit suivant ; locaux, non poussés).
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

## 3. Test `pq_bgsync_test` (nouveau, lié au wallet) : 7 contrôles d'origine (voir §4.4 pour la suite)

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

## 4. Paiements et dépenses BQ pendant la synchro (corrigé le même jour)

### 4.1 Les défauts

Pendant une synchro en arrière-plan, le wallet n'a pas les secrets BQ. Or, à l'arrêt, il revient
à la hauteur où la synchro a commencé (`detach_blockchain`) et ne rejoue que les transactions
qu'il a gardées. Le code de Monero le dit : ce cache doit contenir *toutes* les transactions du
wallet depuis le départ. Deux sortes de transactions BQ n'y étaient pas mises :

- **un paiement reçu sur une adresse BQ** : la détection BQ est coupée pendant la synchro, donc
  rien n'était gardé. Le paiement restait invisible jusqu'à un `rescan_bc` ;
- **une dépense d'une sortie BQ du wallet**, faite par une autre copie du wallet (même graine) :
  - si la sortie était connue avant la synchro, le wallet la marquait dépensée sur le moment,
    mais l'arrêt annulait cette marque et la transaction n'était pas rejouée : la sortie
    revenait « non dépensée » (solde faux, et une dépense ultérieure aurait été refusée par le
    réseau) ;
  - si la sortie avait été reçue pendant la même synchro, la dépense n'était pas reconnue du
    tout.

Ni l'un ni l'autre ne fait perdre de fonds : tout reste sur la chaîne, et `rescan_bc` remet le
wallet d'aplomb.

### 4.2 La correction (`wallet2`)

- **Paiement** : pendant la synchro, une transaction qui porte des sorties BQ est gardée pour le
  rejeu si ses étiquettes de sélection correspondent à une sous-adresse du wallet
  (`pq_tags_match_any`, qui n'utilise que la clé de vue). Si le tableau des empreintes est
  incomplet, la transaction est gardée sans filtre et le rejeu fait le tri. Au rejeu, les
  secrets BQ sont de nouveau en clair et la sortie est confirmée normalement.
- **Dépense d'une sortie connue** : la transaction est gardée, comme une dépense classique.
- **Dépense d'une sortie reçue pendant la synchro** : la transaction est gardée si la clé de la
  sortie dépensée figure dans une transaction déjà gardée
  (`output_key_kept_for_background_replay`).
- **Wallet d'arrière-plan séparé** (mot de passe dédié) : il n'a aucun secret BQ ni tableau des
  empreintes (le tableau n'est jamais écrit sur disque). Le fichier de clés d'arrière-plan
  porte donc un indicateur `bq_background_replay` (1 si le wallet principal a des clés BQ) ; avec
  lui, ce wallet garde toutes les transactions qui portent des sorties BQ, et le wallet
  principal fait le tri en les rejouant à l'ouverture.
- Un wallet classique (sans BQ) ne garde rien de plus.
- Un fichier de clés d'arrière-plan écrit avant cette version n'a pas l'indicateur : il faut
  refaire `setup-background-sync` une fois. Personne n'est concerné aujourd'hui (HFv16 n'est pas
  activé, aucun wallet BQ n'existe sur le réseau principal).

### 4.3 Coût

- Dans le même programme, le filtre par étiquettes fonctionne (mesuré : un paiement BQ à un autre
  wallet n'est pas gardé, clés chiffrées en mémoire ou non). Le cache ne grossit que des
  transactions qui concernent probablement le wallet.
- Le wallet d'arrière-plan séparé garde, lui, toutes les transactions portant des sorties BQ
  vues pendant sa session. Son cache grossit donc avec le trafic BQ du réseau. L'indicateur
  `bq_background_replay` révèle seulement que le wallet a des clés BQ, et il est dans un fichier
  chiffré par le mot de passe d'arrière-plan.
- Piste possible plus tard : donner au wallet d'arrière-plan le tableau des empreintes (il ne
  contient aucun secret, seulement des empreintes de clés publiques ML-KEM), pour qu'il filtre
  comme le wallet principal.

### 4.4 Tests ajoutés à `pq_bgsync_test` (22 contrôles au total)

Pour chacune des 4 configurations :

- un paiement BQ reçu pendant la synchro est retrouvé à l'arrêt ;
- un paiement BQ à un autre wallet n'est pas gardé (contrôle en mode `unattended`, simple
  information avec clés chiffrées en mémoire — il n'est pas gardé non plus) ;
- deux dépenses BQ faites pendant la synchro (sortie connue avant, sortie reçue pendant) sont
  vues à l'arrêt.

Plus :

- témoins sans synchro : le même paiement est trouvé, la même dépense est vue ;
- un wallet classique ne garde aucune transaction BQ ;
- wallet d'arrière-plan séparé : le paiement et sa dépense, vus par lui, sont retrouvés quand le
  wallet principal s'ouvre.

**Sur le code d'avant cette correction**, ces contrôles échouent dans toutes les
configurations : paiement non gardé et introuvable (0 sortie sur 2), dépenses non gardées et
sorties restées « non dépensées ».

**Après correction** : 17 tests autonomes sur 17 ; tests unitaires inchangés (1 239 réussis, les
5 échecs sont les tests DNS sans Internet) ; regtest de bout en bout, cas a et h : 54 contrôles,
tous comme attendu.
