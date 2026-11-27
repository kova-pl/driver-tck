{
    name: "keel_tck_runner",
    version: "0.1.0",
    keel: "0.2.0",
    paths: ["src", "keel.mod"],
    // Stage-1 spells capability names as enum cases.
    capabilities: [.net, .fs, .env, .unsafe],
    // keel-stdlib-compat builds these adapters against std.pg and std.redis.
    // keel-x binds x.pg, x.redis, x.mysql, x.kafka, and x.sqlite from the
    // selected Keel checkout. Legacy targets omit the last three bindings.
    // Both targets use std.http. Bundled packages require no deps entries.
}
