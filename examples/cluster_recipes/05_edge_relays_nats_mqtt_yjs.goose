// Cluster Recipe 05 (`45B` Stateless Edge Relays): NATS Core, MQTT 3.1.1, HTTP Pandaproxy,
// Turbopuffer `/v1/namespaces/:ns` & Yjs/Loro Opaque Room Relay over `gfork_stream` + S3!
import std, sim, storage_sim, gfork_core, gfork_stream, gfork_search, gfork_bridge.lakehouse_relays;

pure fn relay_offset_advanced(o1: u64, o2: u64) -> bool
requires o1 > 0
ensures result == (o2 > o1) {
    return o2 > o1;
}

fn main() {
    var s = sim::Sim {}; sim::init_seed(s, 7, 1000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 8192);
    var core = gfork_core::GforkCore {}; assert(gfork_core::open_sim(core, dev, s));
    var part = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(part, "edge-events"));

    // 1. NATS Core (`SUB` + `PUB` + `PING`) -> durable WAL + `_relay_cursor/nats/*`!
    var nr = gfork_relays::NatsRelay {};
    var ntx: u8[>..] = [];
    let n_in = "PING\r\nSUB orders.* 7\r\nPUB orders.new 5\r\nhello\r\n";
    assert(gfork_relays::nats_handle_bytes(nr, part, core, dev, s, n_in, ntx) == n_in.len);
    assert(nr.pub_count == 1 && find(ntx[..], "PONG\r\n") >= 0 && find(ntx[..], "MSG orders.new 7 5\r\nhello\r\n") >= 0);

    // 2. MQTT 3.1.1 QoS 1 `PUBLISH` -> durable WAL + `PUBACK`!
    var mr = gfork_relays::MqttRelay {};
    var mpkt: u8[>..] = [];
    gfork_relays::mqtt_encode_publish("iot/temp", "23.5", 1, 9, mpkt);
    var mtx: u8[>..] = [];
    let mc, mclose = gfork_relays::mqtt_handle_packet(mr, part, core, dev, s, mpkt[..], mtx);
    assert(mc == mpkt.len && !mclose && mr.pub_count == 1 && mtx.len == 4 && (mtx[0] >> 4) == gfork_relays::MQTT_PUBACK);

    // 3. HTTP Pandaproxy REST produce + cursor-tracked consume.
    var ppart = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(ppart, "http-topic"));
    var pjson: u8[>..] = [];
    assert(gfork_relays::pandaproxy_produce(ppart, core, dev, s, 99, 1, "evt-1", pjson));
    var cjson: u8[>..] = [];
    assert(gfork_relays::pandaproxy_consume(ppart, core, dev, s, "cg1", 10, cjson) == 1);
    assert(find(cjson[..], "evt-1") >= 0);

    // 4. Yjs/Loro opaque room relay + S3 snapshot compaction.
    var ypart = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(ypart, "room-42"));
    let o1, ok1 = gfork_relays::yjs_room_append(ypart, core, dev, s, 1, 1, "yjs-delta-A");
    let o2, ok2 = gfork_relays::yjs_room_append(ypart, core, dev, s, 2, 1, "yjs-delta-B");
    assert(ok1 && ok2 && relay_offset_advanced(o1, o2));
    var s3 = storage_sim::SimS3 {};
    let moff, ok_c = gfork_relays::yjs_room_compact_s3(ypart, core, dev, s, s3, "rooms/room-42.snap");
    assert(ok_c && moff == o2 && ::obj_has(s3, "rooms/room-42.snap"));

    // 5. Turbopuffer `/v1/namespaces/:ns` vector ACL over `gfork_search`!
    let tns, ok_tns = gfork_relays::turbopuffer_parse_ns("/v1/namespaces/docs_v1/query");
    assert(ok_tns && tns == "docs_v1");
    var sidx = gfork_search::SearchIndex {}; assert(gfork_search::search_init(sidx, 4));
    let qv: f32[4] = [1.0, 0.0, 0.0, 0.0];
    assert(gfork_search::upsert_doc(sidx, 7, gfork_relays::turbopuffer_ns_tenant_id(tns), qv[..]));
    var tjson: u8[>..] = [];
    assert(gfork_relays::turbopuffer_query_json(sidx, tns, qv[..], 4, tjson) && find(tjson[..], "\"id\":7") >= 0);
    print("PASS: recipe_05_edge_relays_nats_mqtt_yjs");
}
