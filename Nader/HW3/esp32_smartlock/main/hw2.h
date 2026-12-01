/* HW2 - intrusion physique : bouton GPIO (front descendant) -> interruption -> verrouillage immediat.
 * Signal binaire, aucun calcul. L'etat "scelle" refuse toute ouverture jusqu'a un RESET signe du Pi. */
#pragma once
#include <stdbool.h>
#include "esp_err.h"

typedef void (*hw2_cb_t)(void);        /* appelee depuis la tache HW2 (pas depuis l'ISR) */

esp_err_t hw2_start(hw2_cb_t on_intrusion);   /* GPIO + ISR + tache ; recharge l'etat scelle depuis la flash */
void      hw2_trigger_sim(void);              /* intrusion simulee (topic smartlock/sim/hw2) */
bool      hw2_is_sealed(void);
void      hw2_seal(void);                     /* scelle (et memorise en flash si HW2_PERSIST_SEAL) */
void      hw2_unseal(void);
