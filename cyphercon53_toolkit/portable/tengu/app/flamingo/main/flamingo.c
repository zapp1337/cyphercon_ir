/* flamingo.c - entry point of the flamingo tool (see fl.h). The loader calls app_main; returning from it goes
 * back to the badge's Files app.
 *
 * Start-up transmits nothing: it starts on the SNIFF screen and listens.
 */
#include "badge.h"
#include "badge_ir.h"
#include "fl.h"

#define LOOP_MS       10u
#define BUSY_LOOP_MS  2u                    /* while FARM or BADGE runs */
#define KEYS_PER_TURN 8

int app_main(void)
{
    int api = badge_ir_version();
    fl_link_init();
    fl_ui_init();
    fl_screens_init();
    badge_ir_flush();                       /* starts the receiver; whatever came before is not ours */
    while (!fl_screens_quit()) {
        int key, n = 0;
        while (n++ < KEYS_PER_TURN && (key = fl_ui_key()) != FL_K_NONE)
            fl_screens_key(key);
        fl_screens_step();
        fl_screens_draw();
        if (api != BADGE_IR_API_VERSION)
            fl_ui_hint("this firmware's IR API is another version", "ESC quit");
        else if (fl_l.link_error)
            fl_ui_hint("IR LINK ERROR: the firmware refused a call", "ESC quit");
        fl_ui_flush();
        badge_delay_ms(fl_screens_busy() ? BUSY_LOOP_MS : LOOP_MS);
    }
    return 0;
}
