{
    name: "keel_tck_runner",
    version: "0.1.0",
    keel: "0.2.0",
    paths: ["src", "keel.mod"],
    // Stage-1 spells capability names as enum cases.
    capabilities: [.net, .fs, .env, .unsafe],
    // keel-stdlib-compat builds these adapters against std.pg and std.redis.
    // keel-x stages the adapters with x.pg and x.redis imports and resolves
    // bundled packages from the selected Keel checkout. The first-party paths
    // are x/pg, x/redis, x/mysql, and x/kafka for x.pg, x.redis, x.mysql,
    // and x.kafka. MySQL and Kafka bind when their adapters are implemented.
    // Both targets use std.http. Bundled packages require no deps entries.
}
