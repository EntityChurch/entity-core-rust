//! `entity_sdk::QueryExpression` (`-09-h` step 4 C1) through the real `system/query` handler,
//! not only its encoding: each member it writes is one the handler reads, under the name the
//! handler reads it by. A member written under another name, or as `""`, is ignored or matches
//! nothing, and only the handler's answer shows it.

#![cfg(all(not(target_arch = "wasm32"), feature = "query"))]

use std::sync::Arc;

use entity_sdk::{PeerContextBuilder, QueryExpression};

fn record(entity_type: &str, n: i64) -> entity_entity::Entity {
    entity_entity::Entity::new(entity_type, entity_ecf::to_ecf(&entity_ecf::integer(n)))
        .expect("a record")
}

#[tokio::test]
async fn each_member_narrows_what_system_query_finds() {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .build()
            .expect("peer"),
    );
    let me = ctx.peer_id().to_string();
    for (path, t, n) in [
        ("app/q/a/one", "app/test/note", 1),
        ("app/q/a/two", "app/test/note", 2),
        ("app/q/b/three", "app/test/other", 3),
    ] {
        ctx.store()
            .put_async(&format!("/{me}/{path}"), record(t, n))
            .await
            .expect("put");
    }
    let find = |q: QueryExpression| {
        let fut = ctx.query(q.to_entity().expect("an expression"));
        async move {
            let mut paths: Vec<String> = fut
                .await
                .expect("system/query answers")
                .matches
                .into_iter()
                .map(|m| m.path)
                .filter(|p| p.contains("/app/q/"))
                .collect();
            paths.sort();
            paths
        }
    };

    assert_eq!(
        find(QueryExpression::new().type_filter("app/test/note")).await,
        [format!("/{me}/app/q/a/one"), format!("/{me}/app/q/a/two")],
        "type_filter"
    );
    assert_eq!(
        find(QueryExpression::new().path_prefix(format!("/{me}/app/q/b/"))).await,
        [format!("/{me}/app/q/b/three")],
        "path_prefix"
    );
    assert_eq!(
        find(
            QueryExpression::new()
                .type_filter("app/test/note")
                .path_prefix(format!("/{me}/app/q/"))
                .limit(1)
        )
        .await
        .len(),
        1,
        "limit"
    );
    // ⛔ `""` is not a filter: it sets nothing, so everything under the prefix is found.
    assert_eq!(
        find(
            QueryExpression::new()
                .type_filter("")
                .path_prefix(format!("/{me}/app/q/"))
        )
        .await
        .len(),
        3,
        "an empty type_filter is no filter"
    );
}
