/* From LedgerHQ/app-btec (Apache-2.0). Modified 2026: no About submenu, and a first screen for
 * keys that need their records back. */

#ifdef HAVE_BAGL

#include "glyphs.h"
#include "os.h"
#include "ux.h"

#include "../globals.h"
#include "../handler/validator.h"
#include "menu.h"

UX_STEP_NOCB(ux_menu_ready_step, pnn, {&C_logo, APPNAME, "is ready"});
UX_STEP_NOCB(ux_menu_version_step, bn, {"Version", APPVERSION});
UX_STEP_NOCB(ux_menu_warning_step, bn, {"Prototype", "not for real keys"});
UX_STEP_VALID(ux_menu_exit_step, pb, os_sched_exit(-1), {&C_icon_dashboard_x, "Quit"});
/* In place of "is ready" once derived keys started on this install have lost their states to a
 * cut write, until one of them is started again or takes its record back. */
UX_STEP_NOCB(ux_menu_records_step, pnn, {&C_icon_warning, "Keys need their", "records back"});

UX_FLOW(ux_menu_main_flow,
        &ux_menu_ready_step,
        &ux_menu_version_step,
        &ux_menu_warning_step,
        &ux_menu_exit_step,
        FLOW_LOOP);

UX_FLOW(ux_menu_records_flow,
        &ux_menu_records_step,
        &ux_menu_version_step,
        &ux_menu_warning_step,
        &ux_menu_exit_step,
        FLOW_LOOP);

void ui_menu_main(void) {
    if (G_ux.stack_count == 0) {
        ux_stack_push();
    }
    ux_flow_init(0, keys_need_records() ? ux_menu_records_flow : ux_menu_main_flow, NULL);
}

#endif
