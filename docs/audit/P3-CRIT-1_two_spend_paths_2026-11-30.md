# P3-CRIT-1 — Une sortie BQ avait deux voies de dépense (double dépense, vol quantique)

**Date :** 30 novembre 2026
**Gravité : CRITIQUE — création monétaire et vol.** Portée : HFv16 uniquement, jamais activé →
**aucun impact sur la chaîne live (hf 15), aucun fonds réel exposé, aucune action opérateur requise.**
**Statut : ✅ CORRIGÉ** (ce commit), avec **P3-HAUT-1** (âge minimum de dépense sur la voie PQ).
**Origine :** audit du 23 oct. 2026 (`~/hidering-audit-2026-10-21/03-post-quantique.md`, l. 67-95),
reconfirmé dans le code le 27 nov. 2026 ; le volet « vol quantique » (§2) a été vu le 30 nov.

## 1. Le défaut

Une sortie BQ `P' = x'·G` est une sortie RingCT ordinaire du bucket 0. Elle pouvait être dépensée
par **deux voies**, chacune avec sa propre marque de dépense :

| Voie | Entrée | Marque inscrite | Ce qui l'autorise |
|---|---|---|---|
| post-quantique | `txin_to_key_pq` | key image synthétique `Keccak("HRG_PQ_KI_v1" ‖ P')` | checks (a)-(e), dont (c)/(d) ML-DSA-65 et (d2) Ed25519 par `x'` |
| anneau | `txin_to_key` (CLSAG) | vraie key image `x'·Hp(P')` | la CLSAG, signée avec `x'` |

Rien ne reliait les deux : le propriétaire, qui connaît `x'` (check d2 l'exige), pouvait dépenser la
même sortie **une fois en anneau et une fois en PQ** — création monétaire dès le premier bloc HF16.
Aggravant : une sortie portant un tag `0x08` pouvait être créée dès aujourd'hui (le tx_extra est
libre avant HF16), dépensée en anneau avant HF16, puis re-dépensée en PQ après.

## 2. Le volet vol quantique (vu le 30 nov.)

La voie anneau ne vérifie **rien de post-quantique**. Un attaquant doté d'un ordinateur quantique
calcule `x'` à partir de `P'`, public on-chain (Shor), et dépense la sortie BQ **en anneau**. La
matrice de défaillance de `M-11_risk_acceptance_2026-09-22.md` §4 concluait « Pas de vol » pour
« Ed25519 cassé par Shor » : c'était vrai pour la voie PQ seulement. Tant que la voie anneau restait
ouverte aux sorties BQ, la protection quantique des adresses BQ était nulle.

C'est pourquoi la piste « faire porter la vraie key image à `txin_to_key_pq` » (preuve DLEQ) a été
écartée : elle ferme la double dépense, pas le vol quantique — le premier qui dépense gagne.

## 3. La correction : une seule voie par sortie

Un **prédicat unique**, `Blockchain::get_bq_output_bind_tag`, décide de la voie. Une sortie est
**BQ** si et seulement si :
1. elle a été créée dans un bloc où les règles HF_VERSION_PQ s'appliquent ;
2. sa transaction créatrice publie un tag de liaison (`TX_EXTRA_TAG_PQ_BIND`) pour elle.

Règles de consensus (toutes sans effet avant HFv16) :
- **voie PQ** (`check_tx_inputs`, contrôles PQ) : refuse toute sortie qui n'est pas BQ. Une sortie
  créée avant HFv16, même avec un tag, reste classique : le scénario « préparé dès aujourd'hui »
  est fermé. Le tag trouvé sert ensuite au check (c), qui n'a plus sa propre recherche ;
- **voie anneau** (`scan_outputkeys_for_indexes`) : refuse tout anneau dont un membre (réel ou
  leurre) est une sortie BQ. Comme un anneau cache le membre dépensé, c'est la seule règle qui
  ferme la voie anneau aux sorties BQ ;
- **P3-HAUT-1** : la voie PQ applique les règles de la voie anneau — transaction créatrice
  déverrouillée (`unlock_time`, coinbase à 60 blocs) et sortie profonde d'au moins
  `CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE` (10) blocs.

Côté RPC et wallet :
- `get_outs` (binaire et JSON) ajoute un champ optionnel `pq_only` : vrai pour une sortie BQ ;
- `wallet2::get_outs` ne prend jamais une sortie `pq_only` comme leurre (traitée comme verrouillée).
  La sortie réelle d'une dépense BQ du wallet n'est pas un leurre : elle n'est pas concernée.

## 4. Coût

Avant la hauteur de HF16 : nul (le prédicat s'arrête sur une comparaison de hauteur). Après :
pour chaque membre d'anneau créé après HF16, une lecture de la transaction créatrice élaguée et
l'analyse de son tx_extra. Acceptable pour une première version ; un index en base des sorties BQ
(table LMDB dédiée, vide à la création puisqu'aucune sortie BQ n'existe avant HF16) supprimerait
ce coût. Les wallets non mis à jour ignorent `pq_only` et peuvent prendre une sortie BQ comme leurre :
leur transaction est alors refusée — de toute façon, HF16 impose la mise à jour des binaires.

## 5. Tests

`tests/pq_e2e` (regtest, HFv16 au bloc 1), nouveaux cas — l'outil de test `hrg_pq_spend_tool`
soumet les transactions qu'un wallet honnête ne construit pas :
- **f1** : dépense en anneau d'une sortie BQ (signée avec `x' = x + t`), puis dépense PQ de la même
  sortie par le wallet. Attendu : anneau refusé, PQ acceptée ; `get_outs` marque la sortie `pq_only`.
- **f2** : dépense PQ d'abord, puis dépense en anneau de la même sortie. Attendu : anneau refusé.
- **g** : dépense PQ d'une sortie vieille d'un bloc. Attendu : refusée (P3-HAUT-1).

Exécutions du 30 nov. 2026 (regtest local, binaires Release de cette branche) :
- **sans le correctif** (commit précédent, `CRIT1_XFAIL=1 HAUT1_XFAIL=1`) : f1 et f2 acceptent les
  deux dépenses de la même sortie, minées toutes les deux (« DOUBLE SPEND » dans le journal du test,
  dans les deux ordres) ; g accepte une dépense PQ d'une sortie profonde d'un bloc ;
- **avec le correctif** : les trois refus attendus, avec les messages du démon
  (`E2E_DAEMON_LOGLEVEL="0,verify:ERROR"`) « Ring member … is a BQ output: BQ outputs are spendable
  only through the post-quantum path » (f1, f2) et « PQ input spends output … which is too young » (g) ;
  la suite complète `a b1 b2 c d e f g` passe (75 vérifications, aucun échec).

Non couvert en regtest (HF16 au bloc 1) : le refus en PQ d'une sortie taguée créée avant HF16 —
couvert par lecture du prédicat (§3, point 1).

## 6. Reste ouvert

- Index en base des sorties BQ (§4), si le coût de vérification le justifie.
- Le wallet traite encore comme BQ une sortie taguée créée avant HFv16 (il tenterait la voie PQ,
  refusée par le consensus) : cas sans intérêt pratique, les wallets ne créent pas de sorties BQ
  avant HFv16.
- `m_pq_spent_subaddresses` absent du cache du wallet (point distinct).
