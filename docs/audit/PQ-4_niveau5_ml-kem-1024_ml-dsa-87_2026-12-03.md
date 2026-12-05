# PQ-4 étape 1 — Les adresses BQ passent au niveau 5 : ML-KEM-1024 et ML-DSA-87

**Date :** 3 décembre 2026
**Portée : HFv16 uniquement, jamais activé → aucun impact sur la chaîne live (hf 15), aucun
wallet en service touché, aucune action opérateur requise.** Les adresses classiques B... ne
changent pas.
**Statut : ✅ FAIT** (ce commit). Étape 2 (double signature ML-DSA-87 + SLH-DSA) : faite le
5 déc. 2026 avec SLH-DSA-SHA2-256s (niveau 5), voir `PQ-4_etape2_hybride_slh-dsa-256s_2026-12-05.md`.
**Origine :** décision d'Ab du 3 déc. 2026 : passer les adresses BQ au plus haut niveau de
sécurité standardisé par le NIST (catégorie 5), celui que retient la suite CNSA 2.0 de la NSA.

## 1. Ce qui change

| | Avant (niveau 3) | Après (niveau 5) |
|---|---|---|
| Échange de clés (FIPS 203) | ML-KEM-768 | **ML-KEM-1024** |
| Signature (FIPS 204) | ML-DSA-65 | **ML-DSA-87** |
| Clé publique ML-KEM / chiffré ML-KEM | 1 184 o / 1 088 o | 1 568 o / 1 568 o |
| Clé publique ML-DSA / signature ML-DSA | 1 952 o / 3 309 o | 2 592 o / 4 627 o |
| Autorisation d'une entrée BQ (`auth_blind` + clé + signature) | 5 293 o | 7 251 o |
| Champ `tx_extra` par sortie BQ (chiffré + liaison) | 1 132 o | 1 612 o |
| Adresse BQ (données / caractères) | 1 282 o / 1 770 | 1 666 o / 2 298 |
| Type d'autorisation `auth_type` | `0x01` | **`0x02`** |
| Version d'adresse `auth_ver` | `0x01` | **`0x02`** |
| `MAX_TX_EXTRA_SIZE_PQ` | 8 192 o | **12 288 o** |
| Format de signature hors ligne | v4, octet `\006` | **v5, octet `\007`** |

**Valeurs retirées, jamais réutilisées.** `0x01` (type d'autorisation et version d'adresse
ML-DSA-65) est refusé comme toute valeur inconnue : à l'analyse pour une entrée
(`parse_and_validate_tx_from_blob`), au décodage pour une adresse. Une adresse BQ créée avec la
v2.1.0 n'est donc plus acceptée comme destination. Elle n'a jamais pu recevoir de fonds sur la
chaîne live.

**Plafond `tx_extra`.** Avec 1 612 o par sortie BQ, l'ancien plafond de 8 192 o ne laissait que
4 sorties BQ par transaction. Le plafond passe à 12 288 o, qui garde les 7 sorties BQ mesurées
jusqu'ici (`pq_subaddress_test`, sur de vraies transactions : 7 sorties, 11 317 o).

**Vecteurs figés.** `pq_vector_test` fige de nouvelles valeurs de référence pour ML-KEM-1024 et
ML-DSA-87 (clés, adresse, sorties, liaisons). `V_AUTH_BLIND`, qui ne dépend pas des algorithmes,
est inchangé et sert de témoin. La génération de clés ML-DSA-87 lit exactement un bloc de
32 octets du générateur déterministe (vérifié avec un générateur compteur).

## 2. Wallets BQ existants (créés avant PQ-4)

Toutes les clés BQ d'un wallet dérivent de sa racine post-quantique (`pq_root`, sauvegardée par la
deuxième graine). Le nouveau binaire les **régénère au niveau 5 à l'ouverture** quand le fichier
`.keys` contient des blocs de niveau 3. L'adresse BQ du wallet change ; les deux graines restent
les mêmes et suffisent toujours à tout restaurer.

### Défaut trouvé et corrigé avant le commit

Le premier essai de régénération donnait une adresse stable, mais **différente** de celle qu'on
obtient en restaurant le même wallet depuis ses deux graines. Cause : les secrets du `.keys` sont
déchiffrés **par position** dans un même flux ChaCha20 (Ed25519, puis ML-KEM, puis ML-DSA, puis
`pq_root`). Les blocs de niveau 3 ne passent plus et sont écartés au chargement ; sans eux, le flux
se décalait et `pq_root` était déchiffré avec les mauvais octets. Les clés régénérées dérivaient
alors d'une racine fausse, et la graine BQ affichée aussi.

**Correction.** Au chargement, la taille du bloc stocké est lue avant tout. Un bloc de niveau 3 est
écarté, mais la place de sa partie secrète dans le flux est retenue
(`account_keys::m_legacy_pq_kem_skip`, `m_legacy_pq_dsa_skip`, jamais enregistrés). Le déchiffrement
saute cette place avant `pq_root`. `generate_pq_keys` remet ces sauts à zéro dès que les clés de
niveau 5 sont en place. Au passage, les deux messages d'erreur d'epee sur la taille des blocs ne
s'affichent plus à l'ouverture d'un ancien wallet.

### Vérifié (binaire v2.1.0-9e85dfeb2 contre ce build, wallets jetables, aucun secret affiché)

1. Wallet BQ créé par la v2.1.0 : adresse de 1 770 caractères.
2. Ouvert par ce build : avertissement « BQ keys regenerated », adresse de 2 298 caractères ;
   identique à la deuxième ouverture.
3. Restauré par ce build depuis les deux graines : **même adresse** qu'en 2.
4. Les deux graines affichées par ce build après migration sont celles d'origine (comparées sans
   être affichées).
5. Tant que ce build n'a pas réécrit le `.keys`, la v2.1.0 rouvre le wallet et retrouve son
   ancienne adresse.
6. Après réécriture du `.keys` par ce build (changement de mot de passe) : plus de régénération,
   même adresse. La v2.1.0 l'ouvre comme un wallet classique (« not a post-quantum wallet »), sans
   abîmer le fichier : ce build le rouvre ensuite avec la même adresse.

**Limite.** Revenir à la v2.1.0 après une réécriture du `.keys` par ce build ne donne plus accès
à la partie BQ dans la v2.1.0 (la partie classique reste intacte). La graine BQ reste la
sauvegarde. Sans enjeu tant que HFv16 n'est pas actif.

## 3. Signature hors ligne

Un lot non signé porte le chiffré ML-KEM de chaque source BQ, dont la taille change. Le format
passe en **v5** (octet `\007`) ; un lot **v4** (octet `\006`, niveau 3) est refusé avec un message
demandant de le réexporter. Les lots classiques restent en v3 (octet `\005`), inchangés.

## 4. Ce qui n'est pas relu

- Le sérialiseur boost d'`account_keys` (`account_boost_serialization.h`) n'est utilisé par rien
  aujourd'hui (aucune instanciation). Une archive de niveau 3 ne s'y relirait pas ; il n'en existe
  aucune.
- Un cache de wallet de regtest contenant des transactions BQ de niveau 3 n'est pas relisible.
  Il n'en existe aucun sur la chaîne live.

## 5. Tests

Tout sur ce build, en local (Linux x86-64), le 3 déc. 2026.

- **Tests C++ autonomes** (`tests/standalone/build_pq_test.sh`) : les 15 passent, dont
  `pq_vector_test` (nouveaux vecteurs), `pq_address_test` (une adresse `auth_ver 0x01` est
  refusée), `pq_coldsign_v4_test` (un lot `\006` est refusé), `pq_subaddress_test` (7 sorties BQ,
  11 317 o de `tx_extra`).
- **Tests unitaires** : 1 237 passent. Les 6 échecs tiennent à l'environnement de test, pas au
  code : 5 demandent une résolution DNS (`DNSResolver.*`, `AddressFromURL.Failure`), 1 un programme
  d'aide non compilé (`notify.works`). Les 282 tests post-quantiques, d'adresse et de `tx_extra`
  passent tous. Le gabarit filaire de `txin_to_key_pq` passe de 5 512 à 7 470 o : la hausse
  prévue par les tailles (+1 958 o), puis mesurée. Un test vérifie que le type `0x01` est refusé.
- **Regtest de bout en bout** (`tests/pq_e2e/run.sh`, cas a à h) : 92 vérifications passent,
  aucune défaillance connue tolérée. Dépenses BQ avec et sans change, `sweep_all`, migration
  B... → BQ, transaction hybride, P3-CRIT-1, P3-HAUT-1, état T2.
- **Compatibilité avec la v2.1.0.** Un wallet classique dont ce build a écrit le cache s'ouvre
  dans la v2.1.0 avec le même solde (vérifié sur regtest : 80 blocs minés). Un cache qui contient
  une transaction BQ de niveau 5, reçue ou envoyée, ne s'y ouvre pas : la v2.1.0 ne connaît que
  le niveau 3. Aucun wallet en service n'en contient (HFv16 n'a jamais été actif). Le contrôle
  `compat` de la regtest porte donc désormais sur les wallets du cas d, qui ne voient que des
  transactions classiques. Les autres sont signalés pour information.
- **Pilote de la regtest** : l'expression qui lisait l'adresse BQ à la création du wallet
  s'arrêtait à 2 200 caractères. Elle tronquait les nouvelles adresses (2 298) et faisait échouer
  le financement. Corrigée (plus de borne haute).

## 6. Reste à faire (hors de cette étape)

- Étape 2 : spécification puis implémentation de la double signature ML-DSA-87 + SLH-DSA
  (type `0x03`, seul type accepté au final). Faite le 5 déc. 2026, avec SLH-DSA-SHA2-256s
  (niveau 5, et non 128s) : voir la note de l'étape 2.
- Contrôle des vecteurs figés sur ARM64 (macOS), par la CI.
- Textes publics (livre blanc §6, README, site) : étape 3.
- Inchangé : M-11 (pas d'audit tiers de liboqs, acceptation de risque documentée), vraie hauteur
  d'activation, BQ dans wallet-rpc et la GUI.
