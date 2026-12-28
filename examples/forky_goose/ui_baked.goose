// Compile-time Futamura 1st-Projection layout table for FORKY-GOOSE (`#insert #run`).
namespace ui_baked;

import comptime;
import ui_layout;

#insert #run emit(ui_layout::bake_forky_menu()[..]);
