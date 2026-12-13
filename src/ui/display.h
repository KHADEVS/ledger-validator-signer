#pragma once

#include <stdbool.h>
#include <stdint.h>

/* What the device asks the user to approve: two lines naming the action, then one to three fields. */
extern char g_confirm_action[2][16];
extern char g_confirm_title[3][12];
extern char g_confirm_text[3][2 + 64 + 1];

/* Shows the screens, then calls `done` with the user's answer. A question left a minute without
 * an answer is answered no. */
void ui_confirm(uint8_t fields, void (*done)(bool approved));

/* The status of a question answered no: rejected by the user, or left without an answer. */
uint16_t ui_refusal(void);
