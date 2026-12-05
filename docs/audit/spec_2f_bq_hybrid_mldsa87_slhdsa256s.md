# Spec 2f — Autorisation hybride des dépenses BQ : ML-DSA-87 + SLH-DSA-SHA2-256s

**Date :** 5 décembre 2026.
**Nature : SPÉCIFICATION** (plan PQ-4, étape 2).
**Statut : VALIDÉE** par l'opérateur le 5 déc. 2026 (les 4 points du §11), **puis IMPLÉMENTÉE**
le même jour : voir `PQ-4_etape2_hybride_slh-dsa-256s_2026-12-05.md`, qui décrit aussi deux
ajouts faits pendant l'implémentation (corps d'autorisation sur le tas, signature SLH sautée
pendant le calcul des frais).
**Base :** branche `pq4-niveau5` (`6ec45ab`, PQ-4 étape 1 : ML-KEM-1024 + ML-DSA-87, type `0x02`).
**Décisions en amont (opérateur, 3 déc. 2026) :**
- double signature ML-DSA-87 + SLH-DSA, **les deux au niveau NIST 5** (confirmé par l'opérateur le 5 déc. 2026 ; le plan du 3 déc. notait la variante 128s, de niveau 1) ;
- au final, le consensus n'accepte qu'un seul type d'autorisation : l'hybride `0x03`. `0x01` et `0x02` sont refusés.

Elle modifie la spec 2e (`spec_2e_bq_address_auth_binding.md`) aux endroits indiqués et garde tout le reste. Même règle d'arbitrage : quand la sécurité s'oppose à la taille ou au confort, la sécurité gagne, et l'arbitrage est écrit (⚖) ; les risques qui restent sont énoncés (⚠).

---

## 1. Pourquoi deux signatures

ML-DSA repose sur les réseaux euclidiens (lattices). SLH-DSA repose uniquement sur des fonctions de hachage (ici SHA-2). Ce sont deux familles mathématiques sans lien. Avec les deux, **falsifier une dépense BQ demande de casser les deux** : une percée contre les lattices ne suffit plus, une faiblesse de SHA-2 non plus.

SLH-DSA est le choix le plus conservateur du NIST : sa sécurité ne dépend que de propriétés du hachage, étudiées depuis des décennies. Son prix, ce sont des signatures grandes et lentes à produire.

### 1.1 ⚖ Niveau de SLH-DSA : 256s (catégorie NIST 5)

ML-DSA-87 est de catégorie 5. SLH-DSA-SHA2-256s l'est aussi : **les deux moitiés de l'hybride sont au niveau le plus élevé du NIST**. Si l'une des deux familles tombait, la protection restante serait encore de catégorie 5.

⚖ Coût accepté : c'est la variante la plus lourde. Une entrée BQ passe à environ 37 Ko (§4), contre 15 Ko avec 128s.

Mesuré dans le bac à sable du chat le 5 déc. 2026 (liboqs 0.16, 2 cœurs partagés, ordre de grandeur seulement) :

| Variante | Catégorie NIST | Clé publique | Signature | Génération de clés | Signature | Vérification |
|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 1 | 32 o | 7 856 o | 82 ms | 0,73 s | 1,0 ms |
| SLH-DSA-SHA2-192s | 3 | 48 o | 16 224 o | 128 ms | 1,13 s | 0,9 ms |
| SLH-DSA-SHA2-256s (**retenue**) | 5 | 64 o | 29 792 o | 76 ms | 1,2 s | 2,1 ms |
| ML-DSA-87 (pour comparer) | 5 | 2 592 o | 4 627 o | 0,06 ms | 0,1 ms | 0,05 ms |

Avec 256s, une entrée BQ pèse environ 37 Ko (§4) ; 128s l'aurait gardée vers 15 Ko. Changer de variante avant l'activation ne toucherait que des constantes et un nouveau numéro de type.

Les variantes « f » (rapides) signent environ 9 fois plus vite (256f : 0,13 s contre 1,2 s ici), mais leurs signatures sont bien plus grandes (49 856 o en 256f) et leur vérification plus lente (4,1 ms). Elles ne sont pas retenues : la taille se paie à chaque dépense, sur la chaîne et pour tous les nœuds, alors que la lenteur de signature ne se paie qu'une fois, dans le wallet de celui qui dépense.

---

## 2. Adresse BQ : `auth_ver = 0x03`

Format de la charge utile **inchangé** (1 666 o, environ 2 300 caractères) : l'engagement reste un hash de 32 octets, même s'il couvre maintenant deux clés.

```
auth_commit = Keccak( "HRG_BQ_ADDR_AUTH_v1" ‖ 0x03 ‖ mldsa_pk(2592) ‖ slh_pk(64) )
```

- Même construction que la spec 2e §1.3. Le type entre dans le préimage : une clé d'un autre type ne peut pas ouvrir cet engagement.
- Le préfixe lisible « BQ » a été vérifié pour `auth_ver = 0x03`, avec les deux markers (`0x33` et `0x35`), par une simulation de l'encodage base58 : 5 000 charges aléatoires chacun, toujours « BQ ». La vérification sera refaite par `pq_address_test`, avec le vrai encodeur.
- Une adresse `auth_ver = 0x02` (étape 1, jamais publiée) ou `0x01` (v2.1.0) est **refusée** au décodage.

---

## 3. Clés

### 3.1 ML-DSA-87 : inchangée
- (0,0) : `keys.pq_dilithium`, enregistrée dans `.keys` ;
- les autres sous-adresses : `pqc_dsa_keygen_subaddress`, domaine `HRG_BQ_SUBADDR_DSA_v1`.

### 3.2 SLH-DSA-SHA2-256s : dérivée, jamais enregistrée

Pour **toute** (sous-)adresse, y compris (0,0) :

```
slh_seed  = SHAKE256( "HRG_BQ_SUBADDR_SLH_v1" ‖ racine ‖ major_le4 ‖ minor_le4 )
(pk, sk)  = keygen SLH-DSA-SHA2-256s piloté par ce flux
```

- `racine` = `get_pq_root_secret(keys)` (CRIT-4), comme pour ML-DSA : jamais la clé de vue ni la clé de dépense.
- Le keygen de liboqs lit l'aléa par le hook `randombytes` isolé par thread (MOYEN-4). **Mesuré : un seul appel, 96 octets** (les trois graines de 32 o de FIPS 205). La dérivation est donc déterministe ; `pq_vector_test` doit l'épingler, comme pour ML-DSA-87.
- ⚖ **Rien de nouveau dans `.keys`**, même pour (0,0). Coût : un keygen de l'ordre de 75 ms la première fois qu'une sous-adresse sert dans une session (affichage de l'adresse, contrôle au scan, signature). Le wallet garde en mémoire, par sous-adresse, la clé publique SLH et l'engagement `auth_commit`, calculés à la demande. Gain : pas de changement du format `.keys`, donc pas de décalage du flux de déchiffrement (le défaut corrigé à l'étape 1).
- La clé secrète SLH est rederivée au moment de signer et effacée après (`memwipe`), comme les autres secrets PQ.

---

## 4. Entrée BQ : `auth_type = 0x03`

```
auth_blind(32) ‖ mldsa_pk(2592) ‖ mldsa_sig(4627) ‖ slh_pk(64) ‖ slh_sig(29792)   = 37 107 o
```

soit **37 108 o** avec l'octet de type.

| | Corps d'autorisation | Avec le type |
|---|---|---|
| v2.1.0, `0x01` (ML-DSA-65) | 5 293 o | 5 294 o |
| étape 1, `0x02` (ML-DSA-87) | 7 251 o | 7 252 o |
| **étape 2, `0x03` (hybride niveau 5)** | **37 107 o** | **37 108 o** |

- La taille reste une fonction pure du type. Tout type autre que `0x03` est **refusé au parse** (spec 2e §2.2).
- `auth_blind` est inchangé (spec 2e §2.4).
- Ce qui est révélé à la dépense : les deux clés publiques de la sous-adresse. Comme elles sont constantes par sous-adresse, elles lient entre elles les dépenses de cette sous-adresse, exactement comme `mldsa_pk` seule aujourd'hui (coût T1 inchangé, pas de nouvelle liaison).

---

## 5. Règles de consensus (remplace la spec 2e §3.2 aux lignes marquées)

Pour chaque `txin_to_key_pq in`, avec `hf_version >= HF_VERSION_PQ`, dans cet ordre :

```
(a)  INCHANGÉ  la sortie existe ; pas d'image de clé déjà dépensée
(b)  INCHANGÉ  od.pubkey == in.real_output_key
(b2) INCHANGÉ  od.commitment == commit(in.amount, in.mask)
(c)  MODIFIÉ   require in.auth_type == 0x03                       // sinon déjà refusé au parse
               auth_commit := Keccak("HRG_BQ_ADDR_AUTH_v1" ‖ 0x03 ‖ in.mldsa_pk ‖ in.slh_pk)
               expect      := Keccak("HRG_PQ_BIND_v2" ‖ 0x03 ‖ in.real_output_key ‖ auth_commit ‖ in.auth_blind)
               require expect == bind_tag publié à la création de la sortie
(d)  INCHANGÉ  require ML-DSA-87.Verify(in.mldsa_pk, pq_in_hash, in.mldsa_sig)
(d') NOUVEAU   require SLH-DSA-SHA2-256s.Verify(in.slh_pk, pq_in_hash, in.slh_sig)
(d2) INCHANGÉ  require Ed25519 owner_sig valide (clé à usage unique x')
(e)  INCHANGÉ  conservation monétaire
```

- **Message signé** `pq_in_hash` : hash du préfixe de transaction avec **toutes** les `mldsa_sig`, **toutes** les `slh_sig` et **toutes** les `owner_sig` mises à zéro. Les deux signatures portent sur le même message, sans « contexte » (FIPS 204/205), comme ML-DSA aujourd'hui. ⚖ Pas de confusion possible entre les deux schémas : clés et algorithmes distincts, et le type est engagé dans `auth_commit`.
- **Ordre des vérifications** : du moins cher au plus cher. (c) n'est qu'un hachage ; (d) coûte 0,05 ms et (d') environ 2 ms. Une signature SLH n'est donc vérifiée que si l'entrée ouvre déjà le bon engagement.
- **Les deux sont exigées.** Une entrée dont une seule des deux signatures est valide est refusée.
- `tx_extra` : inchangé (le chiffré ML-KEM et le bind tag restent les mêmes qu'à l'étape 1).

---

## 6. Wallet

- **Signature** : une dépense BQ signe avec ML-DSA-87 puis SLH-DSA. Compter environ 1,2 s de plus par entrée BQ sur la machine de mesure, davantage sur une petite machine. Une transaction à 10 entrées BQ : de l'ordre de 12 s. Le wallet doit l'annoncer (« signature post-quantique en cours… ») plutôt que paraître bloqué.
- **Signature hors ligne** : la machine hors ligne dérive elle-même ses clés SLH depuis sa racine. Le lot non signé ne transporte rien de nouveau : le format v5 de l'étape 1 suffit. Le lot signé contient des entrées `0x03`, qu'un build de l'étape 1 refuse (jamais publié).
- **Contrôle au scan** (spec 2e §3.4) : `auth_commit` est recalculé avec les deux clés publiques de la sous-adresse, prises dans le cache du §3.2.

---

## 7. Taille, frais et limites

- Une entrée BQ pèse environ 37 Ko, cinq fois plus qu'à l'étape 1 (7 Ko). Les frais suivent la taille : une dépense BQ coûtera environ cinq fois plus cher qu'à l'étape 1. Les adresses classiques B... ne changent pas.
- `CRYPTONOTE_MAX_TX_SIZE` = 1 000 000 o : au plus 26 entrées BQ par transaction. Un wallet qui détient beaucoup de petites sorties BQ devra les dépenser en plusieurs transactions.
- **Coût de vérification d'une transaction refusée** : au pire environ 2 ms par entrée BQ pour (d'), et seulement après (c). Une transaction de 1 Mo pleine d'entrées BQ dont les signatures SLH sont fausses coûte donc de l'ordre de 55 ms au nœud qui la rejette, à condition que l'attaquant possède les sorties qui passent (c). À mesurer sur un serveur, et à comparer au coût de vérification d'une transaction classique de même taille.

---

## 8. Migration

- L'étape 1 (`0x02`) n'a jamais été publiée : aucune compatibilité à garder.
- Les wallets BQ de la v2.1.0 suivent le chemin de l'étape 1 (régénération des clés ML-KEM-1024 / ML-DSA-87 depuis la racine). Leur adresse change encore, puisque l'engagement couvre maintenant la clé SLH. Elle n'a jamais pu recevoir de fonds sur la chaîne live.
- Valeurs épinglées à mettre à jour, avec la raison écrite à côté :
  - `test_tx_utils` (gabarit filaire de `txin_to_key_pq`) : 7 470 → 37 326 o prévus (+29 856 = clé SLH 64 + signature 29 792), à mesurer ;
  - `pq_vector_test` : clé SLH de (0,0) et d'une sous-adresse, `auth_commit` v3, adresse ;
  - `pq_address_test` : `auth_ver 0x02` refusé, préfixe « BQ » pour `0x03`.

---

## 9. Tests à écrire

1. Keygen SLH déterministe : 96 octets lus, même clé à chaque fois, vecteurs épinglés.
2. Validateur, entrée avec :
   - les deux signatures valides → acceptée ;
   - seulement ML-DSA valide → **refusée** ;
   - seulement SLH valide → **refusée** ;
   - clé SLH d'une autre sous-adresse → refusée à (c) ;
   - type `0x02` → refusée au parse.
3. Adresse : `0x03` encodée et relue ; `0x02` et `0x01` refusées.
4. Signature hors ligne d'une dépense BQ `0x03`, puis diffusion.
5. Regtest de bout en bout, cas a à h, et compatibilité classique avec la v2.1.0.
6. Mesure du temps de signature dans le wallet, et de vérification sur un serveur.

---

## 10. Risques qui restent

- ⚠ **Taille et frais** (§4, §7) : une dépense BQ pèse environ 37 Ko par entrée et coûte en proportion ; 26 entrées BQ au plus par transaction.
- ⚠ **M-11 inchangé** : liboqs n'a pas d'audit tiers. Son implémentation de SLH-DSA porte le même avertissement que ML-DSA.
- ⚠ **Une dépense BQ reste transparente** (livre blanc §6.2) : la double signature protège contre le vol, pas pour la confidentialité.
- ⚠ **Lenteur de signature** sur petite machine (§6). À mesurer sur la machine la plus modeste qu'on veut supporter.

---

## 11. Ce que l'opérateur doit valider avant le code

1. La variante **SLH-DSA-SHA2-256s**, niveau 5 comme ML-DSA-87 (§1.1), avec son coût : environ 37 Ko et 1,2 s de signature par entrée BQ.
2. La clé SLH **dérivée à la demande**, même pour (0,0), sans rien ajouter à `.keys` (§3.2).
3. Les deux signatures **sans contexte**, sur le même message (§5).
4. Le **remplacement complet** de `0x02` par `0x03`, adresse et entrée, sans période de transition (décision du 3 déc.).
