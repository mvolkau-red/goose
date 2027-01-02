import html;
import regex;
import cli;

#doc_tag("config")
root struct AppCfg {
    #flag_desc("listen host")
    host: u8[>..] = "localhost",
    port:    i64  = 8080,
    verbose: bool = false,
}

#const_check
pure fn positive(n: i64) -> bool {
    return n > 0;
}

fn main() {
    let h0 = html"""<p>Hello $${literal}</p>""";
    print(h0.raw);
    let user = "<bob>&\"alice\"";
    let age = 42;
    let badge = html::raw("<b>VIP</b>");
    let h1 = html"""<div>${user} (${age}) ${badge}</div>""";
    print(h1.raw);

    var r = regex"""[a-z]+[0-9]+""";
    var s1: u8[>..] = []; s1.append("abc123");
    var s2: u8[>..] = []; s2.append("999");
    print(regex::matches(r, s1), " ", regex::matches(r, s2));
    var r2 = regex"""[0-9]+""";
    var s3: u8[>..] = []; s3.append("foo42bar");
    let fstart, _ = regex::find(r2, s3);
    print(fstart);

    var cfg = AppCfg { .. };
    let err = cli::parse_into(cfg, ["--host", "0.0.0.0", "--port=9090", "--verbose"]);
    assert(err.len == 0);
    print(cfg.host, ":", cfg.port, ":", cfg.verbose);
    let u = cli::usage<AppCfg>("app");
    assert(u.len > 0);

    assert(positive(7));
    print("OK");
}
