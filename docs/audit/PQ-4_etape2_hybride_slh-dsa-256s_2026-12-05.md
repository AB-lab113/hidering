# PQ-4 étape 2 — Autorisation BQ hybride : ML-DSA-87 **et** SLH-DSA-SHA2-256s

**Date :** 5 décembre 2026
**Portée : HFv16 uniquement, jamais activé → aucun impact sur la chaîne live (hf 15), aucun
wallet en service touché, aucune action opérateur requise.** Les adresses classiques B... ne
changent pas.
**Statut : ✅ FAIT** (ce commit, local, non poussé : les étapes 1 et 2 partent ensemble à
l'étape 3).
**Origine :** spécification `spec_2f_bq_hybrid_mldsa87_slhdsa256s.md`, validée par Ab le
5 déc. 2026 (« ok pour les 4 ») : variante 256s (niveau 5), clé SLH dérivée à la demande sans
rien ajouter à `.keys`, deux signatures sans contexte sur le même message, remplacement complet
de `0x02` par `0x03` (adresse et entrée).

## 1. Ce qui change

| | Étape 1 (`0x02`) | Étape 2 (`0x03`) |
|---|---|---|
| Clés d'identité d'une (sous-)adresse | ML-DSA-87 | ML-DSA-87 **et** SLH-DSA-SHA2-256s |
| Engagement publié dans l'adresse | Keccak(… ‖ type ‖ mldsa_pk) | Keccak(… ‖ type ‖ mldsa_pk ‖ slh_pk) |
| Corps d'autorisation d'une entrée BQ | 7 251 o | **37 107 o** |
| Entrée BQ complète, gabarit de `test_tx_utils` | 7 470 o | **37 326 o** (prévu, puis mesuré) |
| Signatures vérifiées par entrée BQ | 1 | **2, toutes deux exigées** |
| Adresse BQ (données / caractères) | 1 666 o / 2 298 | inchangé |
| `auth_type` / `auth_ver` | `0x02` | **`0x03`** |
| Fichier `.keys` | — | **inchangé** |

Valeurs retirées et jamais réutilisées : `0x01` (ML-DSA-65, v2.1.0) et `0x02` (ML-DSA-87 seul,
étape 1, jamais publiée). Les deux sont refusées comme toute valeur inconnue : au décodage pour
une adresse, à l'analyse pour une entrée. Le sérialiseur refuse aussi de les écrire.

## 2. Règles de consensus (`Blockchain::check_tx_inputs`)

Dans l'ordre, pour chaque entrée `txin_to_key_pq` :

- (a), (b), (b2) : inchangées.
- **(c)** : l'engagement est recalculé sur **les deux** clés publiques révélées ; le bind tag
  publié à la création de la sortie doit s'ouvrir. Une clé SLH (ou ML-DSA) d'une autre
  sous-adresse, même valide et correctement signée, échoue ici.
- **(d)** : signature ML-DSA-87 (0,05 ms).
- **(d') nouveau** : signature SLH-DSA-SHA2-256s (≈ 2 ms), vérifiée seulement après (c) et (d).
- (d2), (e) : inchangées.

Message signé : le hash du préfixe avec **toutes** les `mldsa_sig`, `slh_sig` et `owner_sig`
mises à zéro. Pas de contexte FIPS 204/205.

## 3. Clés et wallet

- **Dérivation SLH** : `SHAKE256("HRG_BQ_SUBADDR_SLH_v1" ‖ racine PQ ‖ major ‖ minor)` alimente
  le keygen de liboqs via le hook `randombytes` isolé par thread (MOYEN-4), pour **toute** sous-
  adresse, (0,0) compris. Le keygen lit 96 octets en un appel ; c'est épinglé dans
  `pq_vector_test`.
- **Rien n'est ajouté à `.keys`.** Conséquence : l'engagement de l'adresse principale ne peut plus
  être recalculé au chargement, quand la racine est encore chiffrée. Il est maintenant calculé
  par `wallet2::load_keys_buf` juste après le déchiffrement (`refresh_pq_primary_auth_commit`).
  Avant ce moment, l'adresse BQ n'a pas d'engagement et **refuse de s'afficher**, plutôt que
  d'afficher une mauvaise adresse.
- **Cache** : le wallet garde en mémoire l'engagement de chaque sous-adresse dont il a eu besoin
  (contrôle au scan, adresse de change). Un keygen SLH coûte ≈ 75 ms : il est fait une fois par
  sous-adresse et par session, jamais pour toute la table des sous-adresses pré-calculées
  (10 000 par défaut, soit ≈ 12 min si on le faisait).
- **Signature** : ML-DSA-87 puis SLH-DSA, avec la clé secrète SLH re-dérivée au moment de signer
  puis effacée.
- **Signature hors ligne** : inchangée côté format (v5 de l'étape 1). La machine hors ligne
  dérive elle-même ses clés SLH.

## 4. Deux changements ajoutés pendant l'implémentation

### 4.1 Le corps d'autorisation passe sur le tas (mémoire)

**Constat** (mesuré) : `sizeof(txin_v)` valait déjà **7 408 octets** à l'étape 1, contre 64
pour une entrée classique. Le type qui contient toutes les sortes d'entrées (`boost::variant`)
prend la taille de la plus grande, et le corps BQ y était stocké en ligne. Donc **chaque entrée
de chaque transaction en mémoire** (récompenses de bloc et entrées classiques comprises) coûtait
7,4 Ko ; c'était déjà ≈ 5,4 Ko dans la v2.1.0 publiée. Avec l'hybride, ce serait passé à ≈ 37 Ko
par entrée. Un wallet de pool garde le préfixe de chaque transaction reçue : des milliers.

**Correction** : le corps (`pq_input_auth`, 37 075 o) est tenu par `pq_input_auth_box`, un
pointeur avec sémantique de valeur (copie profonde). `sizeof(txin_v)` < 512 o (testé). **Le
format sur la chaîne et dans les fichiers est inchangé**, octet pour octet : le sérialiseur écrit
toujours le même bloc.

Effet sur la v2.1.0 publiée : aucun correctif publié ici (étape 3). À noter pour le journal de
version : les nœuds v2.1.0 paient ≈ 5,4 Ko de mémoire par entrée de transaction.

### 4.2 Signature SLH sautée pendant le calcul des frais

Le wallet construit chaque transaction plusieurs fois en mode `TRANSACTION_CREATE_FAKE` pour
fixer les frais, puis une fois en mode réel. Comme Monero le fait déjà pour les bulletproofs
(`rctSigs.cpp`), une passe FAKE ne dérive pas la clé SLH et ne signe pas : les champs restent à
zéro, avec exactement la même taille. Le coût de ≈ 1,2 s par entrée BQ n'est donc payé qu'une
fois. Le wallet CLI annonce la signature (« signature post-quantique de N entrée(s) BQ en
cours… ») via un nouveau rappel `on_pq_signing`.

## 5. Tests

Tout a été lancé dans le clone cloud (Ubuntu, 2 vCPU Intel Xeon 2,1 GHz, liboqs 0.16.0).

- **Tests autonomes : 15 / 15.** Nouveaux contrôles :
  - `pq_bind_test` : changer l'une seule des deux clés change l'engagement ; les types `0x00`,
    `0x01`, `0x02`, `0x04`, `0x7E`, `0xFF` et toute longueur de clé fausse sont refusés ;
    signature et vérification SLH, signature modifiée, longueur tronquée.
  - `pq_spend_test` : signature ML-DSA cassée → seul (d) refuse, SLH cassée → seul (d') refuse.
  - `pq_sender_clawback_test` (vraies transactions construites par `construct_tx`) : dépense
    honnête acceptée (7 contrôles) ; seulement SLH valide → refusée par (d) ; seulement ML-DSA
    valide → refusée par (d') ; clé SLH d'une autre sous-adresse → refusée par (c) ;
    l'expéditeur, même « quantique », reste refusé par (c).
  - `pq_persistence_test` : après rechargement, pas d'engagement avant déchiffrement, adresse
    refusée ; après `refresh_pq_primary_auth_commit`, adresse identique à l'originale.
  - `pq_address_test` : `0x01` et `0x02` refusés au décodage ; préfixe « BQ » vérifié pour
    `0x03`, sur les deux marqueurs, avec le vrai encodeur.
  - `pq_vector_test` : régénération (4), voir §6.
- **Tests unitaires : 1 239 réussis, 5 en échec.** Les 5 sont les tests DNS qui demandent
  Internet, absent de cet environnement : `AddressFromURL.Failure` et 4 `DNSResolver.*`. Même
  constat qu'à l'étape 1 ; ils passent sur shark. Les 21 tests PQ passent, dont :
  - le gabarit filaire, repiné ;
  - le refus à l'analyse des types `0x7E`, `0x01`, `0x02`, `0x00` et `0x04`, en modifiant
    l'octet dans le blob, comme le ferait un pair hostile ;
  - le refus d'écrire `0x02` ;
  - la copie profonde et le déplacement du corps d'autorisation ;
  - `sizeof(txin_v) < 512`.
- **Regtest de bout en bout (vrai nœud, vrais wallets)** : cas a à i, **105 contrôles, tous
  comme attendu** (« all cases as expected »). Les caches des wallets classiques s'ouvrent dans la
  v2.1.0, solde inchangé. Comme à l'étape 1, un cache qui contient une transaction BQ ne s'ouvre
  pas dans la v2.1.0 ; c'est attendu, et aucune transaction BQ n'existe avant HFv16.
  Le **nouveau cas i** passe par le vrai validateur : chaque transaction modifiée est refusée,
  et le journal du nœud montre à chaque fois la règle attendue.
  - Signature ML-DSA cassée : refusée par (d), « invalid ML-DSA-87 signature ».
  - Signature SLH cassée : refusée par (d'), « invalid SLH-DSA-SHA2-256s signature ».
  - Clé SLH d'une autre sous-adresse : refusée par (c), « binding-tag mismatch ».
  - Octet de type mis à `0x02` : refusée à l'analyse, « Failed to parse transaction ».
  - La dépense honnête de la même sortie est ensuite acceptée et minée, avec
    `auth_type` 3 et un corps de 37 075 octets.

**Mesures :**

| | Valeur |
|---|---|
| Dépense BQ, 1 entrée → 2 sorties (regtest) | **40 603 o** |
| Frais au niveau de priorité le plus bas (5 800 /o) | 0,000 236 HRG |
| Frais au niveau le plus haut (290 000 000 /o, hérité de Monero) | ≈ 11,8 HRG |
| Construction d'une dépense BQ par l'outil de test (2 constructions signées) | 3,1 à 3,3 s |
| Rejet de 26 signatures SLH fausses (une transaction de 1 Mo) | ≈ 34 ms |

L'outil de test `hrg_pq_spend_tool` payait au niveau de frais le plus haut : avec une entrée de
37 Ko, cela dépassait les 20 HRG de la sortie testée. Il paie maintenant au niveau le plus bas,
doublé. Le wallet, lui, payait déjà le niveau le plus bas par défaut.

## 6. Valeurs épinglées qui bougent (et pourquoi)

- `test_tx_utils`, gabarit filaire : 7 470 → **37 326 o** (+ 64 clé SLH + 29 792 signature),
  hash `7ffdff954cb8dd68dcd3dffec11828b9581696d5f2dbaf2fc16fb6b90b260439`.
- `pq_vector_test` (régénération (4), raison écrite dans l'en-tête) : début de l'adresse
  (11 premiers caractères, qui portent `auth_ver`) et son empreinte, engagement de la
  sous-adresse (3,9), bind tag v2. **Ne bougent pas** : toutes les clés ML-KEM et ML-DSA (graine
  brute, compte, par sortie, identité (3,9)), `V_AUTH_BLIND`, bind tag v1, longueur de
  l'adresse. Nouveaux : clés SLH de (0,0) et (3,9), et la lecture de 96 octets en un appel.

## 7. Risques et limites

- ⚠ **Taille et frais** : ≈ 37 Ko et ≈ 5 fois les frais de l'étape 1 par entrée BQ ; au plus
  26 entrées BQ par transaction de 1 Mo.
- ⚠ **Lenteur de signature** : ≈ 1,2 s par entrée BQ sur la machine de mesure. Pas encore
  mesurée sur une petite machine.
- ⚠ **Coût d'une transaction refusée** : au pire une vérification SLH par entrée BQ pour (d'),
  seulement si l'attaquant possède des sorties qui passent (c). Mesuré ici : ≈ 34 ms pour une
  transaction de 1 Mo (26 entrées). Reste à mesurer sur les serveurs.
- **Frais au niveau de priorité le plus haut** : ≈ 11,8 HRG pour une dépense BQ d'une entrée
  (multiplicateur hérité de Monero, appliqué à 37 Ko). Le niveau par défaut coûte ≈ 0,000 24 HRG.
- ⚠ **M-11 inchangé** : liboqs n'a pas d'audit tiers ; son SLH-DSA porte le même avertissement.
- ⚠ **Une dépense BQ reste transparente** (livre blanc §6.2).
- **Scan d'une restauration** : un wallet BQ restauré paie ≈ 75 ms par sous-adresse ayant reçu
  au moins une sortie BQ (le change de chaque dépense BQ va sur une sous-adresse neuve).
- ✅ **Constat antérieur à cette étape, corrigé à part le 5 déc. 2026** (décision A d'Ab,
  commit suivant) : les fichiers de clés « watch-only » et « background » d'un wallet BQ ne
  contiennent plus la racine PQ ni les clés secrètes ML-KEM et ML-DSA. Voir §9.

## 8. Reste à faire

- Étape 3 : textes publics (livre blanc §6, README, site), puis push des étapes 1 et 2 avec
  l'accord d'Ab.
- Mesures sur serveur : vérification d'une transaction BQ pleine, et signature sur la plus
  petite machine qu'on veut supporter.
- Contrôle des vecteurs figés sur ARM64 (macOS) par la CI, au push.

## 9. Fichiers watch-only et background (décision A, 5 déc. 2026)

**Constat.** `get_keys_file_data` n'effaçait que la clé de dépense Ed25519 des fichiers
« watch-only » et « background ». Ces fichiers gardaient la racine PQ, `kyber_sk` et
`dilithium_sk`.

- Classiquement, cela ne permettait pas de dépenser : la signature (d2) exige la clé de dépense.
- Face à un attaquant quantique, en revanche, la racine est la dernière barrière. Il obtient la
  clé à usage unique x' par Shor (spec 2e §3.3), et la racine suffit ensuite à produire les
  signatures (c), (d) et (d').
- Ces fichiers sont justement faits pour être confiés à une machine moins sûre.

**Ces secrets n'y servaient à rien.** Un wallet watch-only ou background ne détecte pas les
sorties BQ. `pq_secrets_usable()` vérifie la clé de dépense, et `unlock_keys_for_pq_scan` refuse
le mode watch-only et la synchro background. *(Une première version de la §7 disait à tort
qu'un watch-only perdrait la surveillance des sous-adresses BQ.)*

**Correction :**

- `account_base::forget_pq_keys()` efface la racine, les clés ML-KEM et ML-DSA, et les champs BQ
  de l'adresse.
- `get_keys_file_data` l'appelle pour les fichiers watch-only et background, et pour tout wallet
  qui est lui-même watch-only ou background.
- La copie de compte de l'instance background l'appelle aussi.
- Au chargement, un wallet watch-only ou background issu d'un fichier plus ancien ignore ces
  secrets et le signale ; ils restent sur le disque jusqu'à ce que le fichier soit recréé.

Un watch-only se comporte désormais comme un watch-only classique : même adresse B..., même clé
de vue, pas d'adresse BQ.

**Non traité ici.** Pendant une synchro en arrière-plan dans le même processus,
`start_background_sync` efface la clé de dépense de la mémoire mais pas les secrets PQ. C'est de
la mémoire de processus, pas un fichier remis à un tiers. `stop_background_sync` ne sait
d'ailleurs restaurer que la clé de dépense.

**Test** `pq_watchonly_test` (nouveau, lié au wallet) : 5 contrôles.

- Fichier watch-only déchiffré à la main : pas de racine, pas de clé ML-KEM ni ML-DSA.
- Fichier background déchiffré de même : idem.
- Chargement du watch-only : même adresse B... et même clé de vue, pas de BQ.
- Faux fichier watch-only « ancien », qui contient encore les secrets : ils sont ignorés au
  chargement.
- Témoin : le wallet complet se recharge avec sa racine et la même adresse BQ.

**Sans le correctif, ce test échoue sur les 4 premiers contrôles** : les deux fichiers
contenaient bien la racine, la clé ML-KEM et la clé ML-DSA. Cela prouve à la fois le défaut et
le test.

