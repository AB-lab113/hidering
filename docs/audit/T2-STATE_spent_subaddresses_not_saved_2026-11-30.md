# T2-STATE — Les subaddresses BQ déjà dépensées étaient oubliées à la réouverture du wallet

**Date :** 30 novembre 2026
**Gravité : MOYENNE — confidentialité (liaison de paiements), aucune perte de fonds.** Portée :
HFv16 uniquement, jamais activé → **aucun impact sur la chaîne live (hf 15), aucun wallet en
service touché, aucune action opérateur requise.**
**Statut : ✅ CORRIGÉ** (ce commit).
**Origine :** défaut relevé le 25 nov. 2026 (« `m_pq_spent_subaddresses` n'est pas enregistré dans
le cache du wallet »), confirmé et reproduit le 30 nov. 2026.

## 1. Le défaut

La règle T2 (spec 2e §4) protège la non-liabilité des adresses BQ. Dépenser une sortie BQ révèle
la clé d'autorisation (`auth_pk`) de la subaddress qui l'a reçue ; tout ce qui partage cette
subaddress partage alors un ensemble de liaison. Le wallet tient donc la liste des subaddresses BQ
déjà engagées dans une dépense, `m_pq_spent_subaddresses`, et s'en sert pour :

- **R-a** : ne plus jamais redonner une de ces subaddresses comme adresse de paiement ;
- **R-b** : ne jamais y placer le change d'une dépense BQ.

La spec 2e §4.1 prévoyait de ranger cette liste « en queue du sérialiseur boost versionné de
`wallet2` ». C'est ce qui avait été fait, mais ce sérialiseur ne sert plus qu'à **relire** d'anciens
caches. Le cache que le wallet **écrit** passe par l'autre sérialiseur (`BEGIN_SERIALIZE_OBJECT`
dans `wallet2.h`, version 2), où la liste ne figurait pas.

Conséquences, constatées :

- **à chaque réouverture**, la liste repart vide. `address bq 0` redonne l'adresse BQ principale
  déjà dépensée, `address bq <i>` redonne l'adresse du change. Un payeur qui reçoit l'une de ces
  adresses place son paiement dans l'ensemble de liaison de la dépense précédente ;
- **après une restauration depuis la graine, ou la suppression du fichier cache** (geste courant de
  dépannage), même résultat, et rien ne permettait de reconstruire la liste ;
- R-c (pas de fusion de deux subaddresses BQ dans une transaction) n'est pas touché : il se décide
  transaction par transaction.

Le choix d'un change neuf (R-b) n'était pas pris en défaut dans les faits : il part de la taille
de la table des subaddresses, enregistrée, donc au-delà des anciens changes. Mais la garde « jamais
un index de la liste » n'avait plus rien à garder.

## 2. La correction

**Enregistrement dans le cache.** La liste est ajoutée au sérialiseur binaire du cache, en
version 3. Cette version n'est écrite que si la liste n'est pas vide. Un wallet qui n'a jamais
dépensé de sortie BQ continue d'écrire la version 2, octet pour octet comme avant. Or aucune
dépense BQ n'est possible avant HFv16 : **tous les wallets en service aujourd'hui restent lisibles
par les binaires précédents** (v2.1.0 et antérieurs). Un cache version 3 ne l'est pas ; cela ne
concerne qu'un wallet ayant dépensé du BQ, donc après HFv16, que ces anciens binaires ne suivront de
toute façon pas (leur hauteur d'activation est provisoire).

**Reconstruction depuis la chaîne.** En scannant les transactions (`process_new_transaction`), le
wallet marque désormais :

1. la subaddress de toute sortie BQ à lui dépensée par une entrée `txin_to_key_pq` (depuis
   P3-CRIT-1, c'est la seule voie de dépense d'une sortie BQ) ;
2. si la transaction dépense au moins une de ses sorties BQ, les subaddresses des sorties BQ
   qu'elle lui paie : c'est le change de sa propre dépense.

Un paiement BQ reçu d'un tiers (aucune sortie BQ du wallet dépensée) **n'est pas marqué** : cette
subaddress n'a encore rien révélé. Un wallet restauré ou privé de son cache retrouve ainsi la
liste en rescannant ; un wallet dont une copie a dépensé reste aussi à jour.

## 3. Ce qui reste (assumé)

- **Transaction construite mais jamais minée** (abandonnée, ou diffusée puis sortie du mempool) :
  le marquage fait à la construction n'existe que dans le cache. Si le cache est perdu, la chaîne
  ne permet pas de le retrouver. Si la transaction avait été diffusée, des nœuds ont pu voir la clé
  d'autorisation. Cas rare.
- **Marquage par excès** : un paiement à soi-même au sein d'une dépense BQ marque aussi la subaddress
  destinataire. Cela retire un index de plus, sans autre effet.
- **Jamais de démarquage** (réorganisation de chaîne comprise) : choix prudent, conforme à la spec
  (« marqué à la construction, pas à la confirmation »).
- **Wallets en lecture seule et signature à froid** : inchangés (un wallet en lecture seule ne voit
  pas les sorties BQ, point déjà ouvert).

## 4. Tests

- `src/crypto/pq_auth_binding_test.cpp`, test (4) (programme autonome, `tests/standalone/build_pq_test.sh`) :
  - (a) marquer deux subaddresses, enregistrer, rouvrir dans un nouvel objet : toujours marquées,
    R-a refuse, une subaddress non dépensée ne l'est pas ;
  - (b) octets du cache : version 2 sans dépense BQ, version 3 avec ;
  - (c) wallet privé de son cache qui rescanne un paiement reçu puis une dépense BQ avec change
    sur 0/6 : 0/0 et 0/6 marqués, le paiement reçu seul ne marque rien, 0/2 jamais marqué.
  - Avant correction : (a), (b) et (c) échouent tous trois sur le marquage, pas sur leur mise en
    place.
- `tests/pq_e2e/bq_spend_e2e.py`, cas **h** (regtest) : dépense BQ, puis `address bq 0` et
  `address bq <change>` avant fermeture, après réouverture de la CLI, et après suppression du cache
  et rescan ; une subaddress jamais utilisée doit, elle, rester distribuée. Avant correction :
  4 échecs attendus (drapeau `T2STATE_XFAIL=1`) ; après : tout passe.
- Compatibilité : avec `OLD_WALLET_BIN`, les wallets classique et BQ de destination (caches écrits
  par ce build, sans dépense BQ) s'ouvrent dans le binaire précédent avec le même solde.
