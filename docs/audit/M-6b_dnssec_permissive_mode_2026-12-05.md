# M-6b — La protection DNSSEC des seeds (M-6) ne fonctionnait pas : `val-permissive-mode`

**Date :** 5 décembre 2026
**Portée : daemon (amorçage d'un nouveau nœud par les seeds DNS) et wallet (OpenAlias). Aucun
effet sur le consensus.** Le défaut est présent dans la v2.1.0 et sur `deploy/mainnet`.
**Statut : ✅ CORRIGÉ** (ce commit, branche `m6-dnssec`). Déploiement sur les serveurs et
publication : à décider par l'opérateur.
**Origine :** test unitaire `DNSResolver.DNSSECFailure`, lancé pour la première fois avec un
vrai accès DNS (PC de l'opérateur, 3 déc. 2026).

## 1. Le défaut

M-6 (12 juin 2026, commit `fbf0e0600`) fait ignorer au daemon une réponse de seed dont la
signature DNSSEC est fausse : `if (avail && !valid)` dans `src/p2p/net_node.inl`. La zone
`hidering.org` est signée (DS publié en juin 2026).

Mais `src/common/dns_utils.cpp` réglait libunbound en `val-permissive-mode: yes` (ajouté en mai
2026, commit `b74c8da50`). Dans ce mode, le validateur d'unbound change une réponse « bogus »
(signature fausse) en « indeterminate » (`validator/validator.c`). `get_record()` rendait alors
`dnssec_available = false` : une réponse falsifiée ressemblait à une zone non signée, et la
condition de M-6 ne se déclenchait jamais.

**Effet.** Un attaquant capable de falsifier les réponses DNS sur le chemin vers les résolveurs
publics (TCP 53, non chiffré) pouvait fournir de faux seeds à un nouveau nœud, et M-6 ne l'en
empêchait pas. Pour OpenAlias, l'utilisateur voyait déjà l'avertissement « DNSSEC validation was
unsuccessful » dans tous les cas. Les points de contrôle DNS sont désactivés (domaines
`.invalid`) et `net::dnssec::resolve_hostname` n'a aucun appelant.

**Preuve.** `DNSResolver.DNSSECFailure` interroge `dnssec-failed.org`, dont la signature est
volontairement cassée. Le test attend `avail = true` ; le résolveur de HIDERING rendait
l'adresse avec `avail = false`.

## 2. Mesure avant correction (5 déc. 2026, depuis le réseau du PC de l'opérateur)

Outil de test hors dépôt (`hrg_dns_check`, résolveur `tools::DNSResolver` de HIDERING), en deux
versions : le code actuel, et le même sans `val-permissive-mode`. Il interroge d'abord la liste de
résolveurs du daemon, puis chaque résolveur seul.

| | Code actuel | Sans `val-permissive-mode` |
|---|---|---|
| seed1, seed2 (liste du daemon) | acceptés, signature valide | acceptés, signature valide |
| `dnssec-failed.org` | **accepté** (avail=0) | **rejeté** (avail=1, valid=0) |
| `google.com` (non signé) | accepté | accepté |

- Résolveurs un par un : 194.150.168.168, 80.67.169.40, 89.233.43.71, 109.69.8.51,
  193.58.251.251 et 1.1.1.1 donnent le même résultat. Aucun ne retire les signatures. C'était
  la raison donnée en mai pour activer le mode permissif ; elle ne se vérifie plus.
- Quad9 (9.9.9.9 et 149.112.112.112) n'a répondu à aucune requête depuis ce réseau, dans les
  deux versions. La liste du daemon est passée aux résolveurs suivants.
- `dig` via 1.1.1.1 : DS de `hidering.org` publié (clé 52475, algorithme 8), seed1 et seed2
  signés et validés (drapeau `ad`).
- Limite : un seul réseau mesuré. seed3 et seed4, présents dans la liste du daemon, n'ont pas
  été mesurés.

## 3. Correction

1. **`src/common/dns_utils.cpp`** : les deux `ub_ctx_set_option("val-permissive-mode:", "yes")`
   sont retirés. Une réponse « bogus » remonte comme telle et M-6 la rejette. Une zone non signée
   se résout toujours (« insecure »). Le commentaire de la liste de résolveurs est mis à jour
   avec la mesure ci-dessus.
2. **Seeds de secours dans le code** (`get_ip_seed_nodes`, mainnet) : seed1 et seed2 tels que
   résolus le 5 déc. 2026, `135.125.243.137:19740` et `207.180.211.96:19740`.
   - Pourquoi : une réponse falsifiée, désormais rejetée, ne doit pas laisser un nouveau nœud
     sans aucun seed.
   - L'ancienne raison de ne pas en avoir (Flux, qui déplaçait les seeds) ne tient plus : ils
     sont sur des VPS fixes.
   - `MIN_WANTED_SEED_NODES` vaut 12, donc avec nos 2 à 4 noms de seeds, ces adresses sont en
     pratique toujours ajoutées à côté des réponses DNS (les doublons sont retirés). Elles sont
     aussi essayées quand aucun seed ne répond.
   - Si un serveur de seed change d'adresse, il faut changer l'enregistrement DNS **et** ces
     adresses, dans une release. D'ici là, les nœuds essaient aussi l'ancienne adresse.
3. **`DNS_SEEDS.md`** : sections DNSSEC et adresses de secours mises à jour. Le reste du
   document, qui parle encore de Flux, n'est pas repris ici.

**Conséquence à connaître.** La zone `hidering.org` doit rester correctement signée. Une
signature expirée ou cassée rend désormais les seeds inutilisables par le DNS ; les nouveaux
nœuds passent alors par les adresses de secours.

## 4. Tests

- **Compilation complète** de la branche (daemon, wallet, tests unitaires) : réussie.
- **Tests unitaires**, dans un environnement sans DNS : 1 246 lancés, 1 238 passés, 3 sautés.
  Les 5 échecs sont les tests qui demandent un accès DNS (`DNSResolver.*`,
  `AddressFromURL.Failure`).
- **Sur le PC de l'opérateur (Ubuntu 24.04, vrai accès DNS), 5 déc. 2026, binaires de cette
  branche :**
  - tests unitaires DNS : les 9 passent, dont `DNSResolver.DNSSECFailure`, qui échouait avant la
    correction ;
  - outil de test avec le résolveur corrigé : seed1 (135.125.243.137), seed2 (207.180.211.96),
    seed3 (207.180.214.164) et seed4 (167.86.74.202) sont acceptés avec une signature valide,
    par la liste du daemon et par chaque résolveur qui répond. `dnssec-failed.org` est rejeté
    partout. `google.com` (non signé) se résout. Quad9 ne répond toujours pas depuis ce réseau ;
  - **daemon, DNS normal** : 4 seeds trouvés par le DNS, plus les adresses de secours (les mêmes
    que seed1 et seed2, donc 4 seeds au total). Poignée de main réussie avec seed1, 9 connexions
    en 90 s ;
  - **daemon, résolveur qui ne répond pas** (`DNS_PUBLIC=tcp://9.9.9.9`) : 0 réponse DNS, le
    daemon passe aux adresses de secours (« falling back to defaults », 2 seeds). Poignée de
    main réussie avec seed1 et seed2, 14 connexions en 90 s.
- **Remarque, sans lien avec la correction.** Depuis ce réseau, `google.com` revient en
  192.0.0.88 par les 5 résolveurs européens, et avec une vraie adresse de Google par 1.1.1.1.
  Quelque chose sur ce chemin semble modifier des réponses à des noms non signés, ce que DNSSEC
  empêche pour `hidering.org`. Origine non vérifiée.
