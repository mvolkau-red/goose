// Compile-time Futamura 1st-Projection layout table for SECTOR-09 (`#insert #run`).
namespace ui_baked;

import comptime;
import ui_layout;

#insert #run emit(ui_layout::bake_menu_layout()[..]);
