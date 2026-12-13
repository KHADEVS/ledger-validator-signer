#ifdef HAVE_BAGL

#include "io.h"
#include "ux.h"

#include "../sw.h"
#include "display.h"
#include "menu.h"

/* A question left on the screen is answered no after a minute: while it waits, the device signs
 * nothing else. The ticker comes every 100 ms. */
#define WAIT_TICKS 600

char g_confirm_action[2][16];
char g_confirm_title[3][12];
char g_confirm_text[3][2 + 64 + 1];

static void (*g_done)(bool approved);
static uint16_t g_ticks;
static bool g_late;

static void choice(bool approved) {
    void (*done)(bool) = g_done;
    g_done = NULL;
    if (done != NULL) {
        done(approved);
    }
    ui_menu_main();
}

void app_ticker_event_callback(void) {
    if (g_done != NULL && ++g_ticks >= WAIT_TICKS) {
        g_late = true;
        choice(false);
    }
}

uint16_t ui_refusal(void) {
    return g_late ? SW_TIMEOUT : SW_DENY;
}

UX_STEP_NOCB(ux_confirm_review_step, pnn, {&C_icon_eye, g_confirm_action[0], g_confirm_action[1]});
UX_STEP_NOCB(ux_confirm_first_step,
             bnnn_paging,
             {.title = g_confirm_title[0], .text = g_confirm_text[0]});
UX_STEP_NOCB(ux_confirm_second_step,
             bnnn_paging,
             {.title = g_confirm_title[1], .text = g_confirm_text[1]});
UX_STEP_NOCB(ux_confirm_third_step,
             bnnn_paging,
             {.title = g_confirm_title[2], .text = g_confirm_text[2]});
UX_STEP_CB(ux_confirm_approve_step, pb, choice(true), {&C_icon_validate_14, "Approve"});
UX_STEP_CB(ux_confirm_reject_step, pb, choice(false), {&C_icon_crossmark, "Reject"});

UX_FLOW(ux_confirm_one_flow,
        &ux_confirm_review_step,
        &ux_confirm_first_step,
        &ux_confirm_approve_step,
        &ux_confirm_reject_step);

UX_FLOW(ux_confirm_two_flow,
        &ux_confirm_review_step,
        &ux_confirm_first_step,
        &ux_confirm_second_step,
        &ux_confirm_approve_step,
        &ux_confirm_reject_step);

UX_FLOW(ux_confirm_three_flow,
        &ux_confirm_review_step,
        &ux_confirm_first_step,
        &ux_confirm_second_step,
        &ux_confirm_third_step,
        &ux_confirm_approve_step,
        &ux_confirm_reject_step);

void ui_confirm(uint8_t fields, void (*done)(bool approved)) {
    g_done = done;
    g_ticks = 0;
    g_late = false;
    ux_flow_init(0,
                 fields == 3   ? ux_confirm_three_flow
                 : fields == 2 ? ux_confirm_two_flow
                               : ux_confirm_one_flow,
                 NULL);
}

#endif
