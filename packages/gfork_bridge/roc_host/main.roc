# Stage 37A-3: Roc `platform "gfork-web"` Application Dogfood (`main.roc`).
# Pure Roc app invoking `Gfork.put!`, `Gfork.get!`, `Gfork.lsn!`, and `Gfork.del!`
# hosted over `libgfork.a` via `host.zig` (0 SQL, 10-40 ns embedded reads).
app [main!] { pf: platform "./platform.roc" }

import pf.Gfork

main! : {} => Result {} Str
main! = \{} ->
    key = Str.to_utf8 "user:42"
    val = Str.to_utf8 "Ada Lovelace"
    lsn1 = Gfork.put! key val
    if lsn1 == 0 then
        Err "gfork_kv_put failed"
    else
        when Gfork.get! key is
            Ok bytes ->
                if bytes == val && Gfork.lsn! {} >= lsn1 then
                    lsn2 = Gfork.del! key
                    if lsn2 > lsn1 then
                        Ok {}
                    else
                        Err "gfork_kv_del failed"
                else
                    Err "value or lsn mismatch"

            Err NotFound ->
                Err "missing key"
