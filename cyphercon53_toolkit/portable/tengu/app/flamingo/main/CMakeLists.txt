# cyphercon53.c, cyphercon53.h, keys_table.c and badge_ir.h are not kept in this folder. tools/stage.sh puts the
# first three here (the protocol core from portable/c, and the key table made by tools/gen_keys.py) and
# badge_ir.h next to badge.h in the firmware's sdk folder.
idf_component_register(
    SRCS "flamingo.c" "fl_screens.c" "fl_ui.c" "fl_link.c" "fl_text.c" "fl_libc.c" "cyphercon53.c" "keys_table.c"
    INCLUDE_DIRS "." "../../../sdk")
