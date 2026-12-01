# Ayoub — SW2 (rejeu) & HW2 (intrusion)

Deux attaques + contre-mesures ajoutées au SmartLock, sur le même modèle que les
autres binômes (Nader : SW3/HW3, Houssine : SW1/HW1). Chaque attaque suit
l'enchaînement : **faiblesse → attaque → détection → réaction.**

- **SW2 — rejeu (replay)** : un attaquant rejoue une commande d'ouverture déjà
  envoyée au verrou. Défense : commandes **signées** `CMD:compteur:horodatage:hmac`
  (HMAC-SHA256 + compteur croissant en flash + horodatage dans une fenêtre).
- **HW2 — intrusion physique** : le boîtier est forcé (bouton GPIO4). Défense :
  **verrouillage immédiat + scellé** ; plus aucune ouverture tant qu'un RESET signé
  n'a pas levé le scellé.

La logique de sécurité vit dans le **firmware ESP32** (seul le verrou décide).
Le Raspberry Pi ne fait qu'**envoyer des demandes** et piloter les bascules.

---

## 1. Fichiers

### Firmware ESP32 (intégrés dans `Nader/HW3/esp32_smartlock/main/`)
| Fichier | Rôle |
|---|---|
| `sw2.c` / `sw2.h` | Vérification des commandes signées (HMAC, horodatage, compteur flash). |
| `hw2.c` / `hw2.h` | Bouton d'intrusion (GPIO4 → interruption → scellé), état scellé en flash. |
| `smartlock_config.h` | Clé HMAC `SW2_KEY`, fenêtre horaire, GPIO du bouton, options. |

> Ces 5 fichiers sont présents **ici** (référence d'Ayoub) **et** copiés dans
> `main/` du projet ESP32, où ils sont compilés (`CMakeLists.txt` mis à jour).
> `smartlock.c` a été mis à jour pour appeler SW2/HW2 (init, topics, handlers).

### Côté Raspberry Pi (scripts, dans ce dossier)
| Fichier | Rôle |
|---|---|
| `sw2_cmd.py` | Fabrique/publie une commande **signée** : `open`, `reset`, `protect on/off`. |
| `sw2_attack.py` | **Attaque** par rejeu : capture une commande signée et la **rejoue**. |
| `hw2_sim.py` | Déclenche l'**intrusion simulée** + bascule de protection HW2. |

Dépendance Pi : `paho-mqtt` (`pip install paho-mqtt`).
`sw2_counter.txt` (créé par `sw2_cmd.py`) garde le compteur anti-rejeu.

---

## 2. Topics MQTT

| Topic | Sens | Utilisé par |
|---|---|---|
| `smartlock/door/cmd` | commande signée `CMD:ctr:ts:hmac` (ou JSON du dashboard) | `sw2_cmd.py`, `sw2_attack.py` |
| `smartlock/protection/sw2` | bascule défense SW2 `{"enabled":bool}` (retenu) | `sw2_cmd.py protect` |
| `smartlock/protection/hw2` | bascule défense HW2 `{"enabled":bool}` (retenu) | `hw2_sim.py protect` |
| `smartlock/sim/hw2` | intrusion simulée (comme le bouton) | `hw2_sim.py intrusion` |
| `smartlock/alerts` | alerte émise par l'ESP32 (`SW2_replay`, `HW2_intrusion`) | lu par le dashboard |
| `smartlock/door/denied` | refus détaillé (journal "Refusé" du dashboard) | lu par le dashboard |

La **clé HMAC** est partagée entre `smartlock_config.h` (`SW2_KEY`) et `sw2_cmd.py`
(`KEY`) : les deux doivent être **identiques**. Les octets de la clé sont les
**caractères** de la chaîne (pas sa valeur hexa décodée).

---

## 3. Démonstrations

Remplacer `<IP>` par l'IP du Pi/broker (banc réel : `10.224.145.51`).

### SW2 — rejeu
```bash
# 1) Protection DÉSACTIVÉE : le rejeu réouvre (version vulnérable)
python3 sw2_cmd.py --broker <IP> protect off
python3 sw2_attack.py --broker <IP> sniff      # capture une ouverture signée, puis la rejoue
#    -> le verrou s'OUVRE sur la commande rejouée

# 2) Protection ACTIVÉE : le rejeu est refusé
python3 sw2_cmd.py --broker <IP> protect on
python3 sw2_cmd.py --broker <IP> open          # ouverture signée légitime (compteur N)
python3 sw2_attack.py --broker <IP> replay "OPEN:N:...:hmac..."
#    -> ESP32 : SW2_REPLAY (compteur déjà vu) -> refus + LED violette + alerte
```

### HW2 — intrusion
```bash
python3 hw2_sim.py --broker <IP> protect on    # protection HW2 active
python3 hw2_sim.py --broker <IP> intrusion     # -> verrou FERMÉ + SCELLÉ (LED bleue fixe)
#    toute ouverture (badge / OPEN signé / UART) est refusée : "sealed"
python3 sw2_cmd.py --broker <IP> reset         # RESET signé -> lève le scellé, verrou réutilisable
```

---

## 4. Comportement par défaut (sûr)

- Au démarrage de l'ESP32, **SW2 et HW2 sont ACTIFS** par défaut (`static volatile
  bool sw2_protection = true; hw2_protection = true;` dans `smartlock.c`).
- La **signature HMAC est toujours vérifiée**, protection SW2 active ou non : une
  commande non signée ou mal signée est refusée dans tous les cas. La bascule SW2
  ne contrôle que la partie anti-rejeu (horodatage + compteur).
- `SW2_ALLOW_LEGACY_JSON_OPEN 1` (dans `smartlock_config.h`) laisse le dashboard
  actuel (`sw3_server.py`, qui envoie du JSON non signé) continuer à ouvrir sans
  modification du Pi. Passer à `0` pour exiger une commande signée à chaque
  ouverture (il faut alors que le dashboard signe ses OPEN).
