# Stage 37A-3: Hosted `Gfork` Effect Module (`packages/gfork_bridge/roc_host/Gfork.roc`).
# Wraps the per-thread `libgfork.a` host effects exposed by `host.zig` (generated from `glue.goose`).
hosted [
    put!,
    get!,
    del!,
    lsn!,
]

put! : List U8, List U8 => U64
get! : List U8 => Result (List U8) [NotFound]
del! : List U8 => U64
lsn! : {} => U64
