# Stage 37A-3: Roc 0.1.0 Platform Header (`platform.roc`) exposing `Gfork` hosted effects.
platform "gfork-web"
    requires {} { main! : {} => Result {} Str }
    exposes [Gfork]
    packages {}
    imports []
    provides [main_for_host!]

main_for_host! : {} => Result {} Str
main_for_host! = main!
