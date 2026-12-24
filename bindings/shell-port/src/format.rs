//! What the shell prints for a handler result, a compute evaluation, a subgraph and a bootstrap,
//! written once. Godot and the browser each carried a copy of every function here.

use entity_hash::Hash;

/// `abcd…wxyz`: a hash short enough for a row.
pub fn short_hash(h: &Hash) -> String {
    let hex = h.to_hex();
    if hex.len() >= 8 {
        format!("{}…{}", &hex[..4], &hex[hex.len() - 4..])
    } else {
        hex
    }
}

/// One handler result: its status line, then its body.
pub fn handler_result(result: &entity_handler::HandlerResult) -> String {
    let mut out = format!(
        "status={} type=\"{}\" hash={} size={} bytes",
        result.status,
        result.result.entity_type,
        result.result.content_hash,
        result.result.data.len(),
    );
    if !result.included.is_empty() {
        out.push_str(&format!(" +{} included", result.included.len()));
    }
    out.push('\n');
    out.push_str(&entity_shell::format::entity_data(&result.result.data));
    out
}

/// `compute eval`'s two rows.
pub fn compute_eval_result(r: entity_sdk::ComputeEvalResult) -> String {
    use entity_sdk::ComputeValue;
    let v = match &r.value {
        ComputeValue::Null => "Null".to_string(),
        ComputeValue::Bool(b) => format!("Bool({b})"),
        ComputeValue::Int(n) => format!("Int({n})"),
        ComputeValue::Uint(n) => format!("Uint({n})"),
        ComputeValue::Float(f) => format!("Float({f})"),
        ComputeValue::Bytes(b) => format!("Bytes({} bytes)", b.len()),
        ComputeValue::Text(s) => format!("Text({s:?})"),
        ComputeValue::Hash(h) => format!("Hash({})", short_hash(h)),
        ComputeValue::Array(a) => format!("Array({} elems)", a.len()),
        ComputeValue::Map(m) => format!("Map({} pairs)", m.len()),
        ComputeValue::Entity(e) => format!("Entity({})", e.entity_type),
        ComputeValue::Closure(e) => format!("Closure({})", e.entity_type),
        ComputeValue::Error(e) => format!("Error({})", e.entity_type),
    };
    format!(
        "  value: {}\n  entity type: {}",
        v, r.result_entity.entity_type
    )
}

/// `compute show`'s rows for one installed subgraph.
pub fn subgraph_rows(s: entity_sdk::compute::InstalledSubgraph) -> Vec<(String, String)> {
    vec![
        ("subgraph".into(), s.subgraph_path),
        ("root expression".into(), s.root_expression_path),
        ("result path".into(), s.result_path),
        ("status".into(), s.status),
        ("installed by".into(), short_hash(&s.installed_by)),
        (
            "installation grant".into(),
            short_hash(&s.installation_grant),
        ),
    ]
}

/// `bootstrap`'s and `bootstrap import`'s rows.
pub fn bootstrap_result(r: entity_sdk::BootstrapResult) -> Vec<(String, String)> {
    use entity_sdk::BootstrapResult::*;
    match r {
        AlreadyBootstrapped {
            identity_hash,
            quorum_id,
        } => vec![
            ("status".into(), "already bootstrapped".into()),
            ("identity".into(), short_hash(&identity_hash)),
            ("quorum".into(), short_hash(&quorum_id)),
        ],
        Bootstrapped {
            identity_hash,
            quorum_id,
            controller_cert,
            peer_config_path,
            issued_caps,
        } => {
            let mut rows = vec![
                ("status".into(), "bootstrapped".into()),
                ("identity".into(), short_hash(&identity_hash)),
                ("quorum".into(), short_hash(&quorum_id)),
                ("controller cert".into(), short_hash(&controller_cert)),
                ("peer config".into(), peer_config_path),
            ];
            if !issued_caps.is_empty() {
                rows.push((
                    "issued caps".into(),
                    issued_caps
                        .iter()
                        .map(short_hash)
                        .collect::<Vec<_>>()
                        .join(", "),
                ));
            }
            rows
        }
    }
}

/// `bootstrap status`'s rows.
pub fn bootstrap_status(s: entity_sdk::BootstrapStatus) -> Vec<(String, String)> {
    let mut rows = vec![
        ("bootstrapped".into(), s.bootstrapped.to_string()),
        ("identity".into(), short_hash(&s.identity_hash)),
    ];
    if let Some(q) = s.quorum_id {
        rows.push(("quorum".into(), short_hash(&q)));
    }
    if let Some(p) = s.peer_config_path {
        rows.push(("peer config".into(), p));
    }
    rows
}
