//! ⭐ **Keep mine keeps this peer's own edit, whichever edit the folder shows at the name**
//! (entity-browser-rust `B-135` §4; `EXTENSION-REVISION` 4.0 §2.2, *which write is mine is the
//! reader's, and is computed*).
//!
//! Two members of one *Let me choose* folder edit `notes.txt` apart, and B pulls A. The record
//! names the two writes and the one the folder shows (the smaller content hash), never a side, so
//! B's own edit is at the name in some rounds and A's in others. In every round the conflict B
//! reads names B's edit as `ours`, and *keep mine* leaves B's bytes at the name; the rounds must
//! cover both orders. **Falsify:** `Conflict::from_record` with no noted sides, so `ours` is the
//! shown edit (red: a round where the folder shows A's edit).

mod common;

use common::{bound, edit, open_conflicts, sync, two, NAME};
use entity_sdk_files::folder_sync::{self, Hold, Side};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_mine_keeps_mine_whichever_edit_the_folder_shows() {
    let t = two(90).await;
    let (ad, bd, folder) = (&t.a, &t.b, t.folder.as_str());
    let (mut shown_mine, mut shown_theirs) = (0, 0);
    for round in 0..8u32 {
        edit(bd, folder, format!("B round {round}").as_bytes()).await;
        let b_edit = bound(bd, folder).await.expect("B's record at the name");
        edit(ad, folder, format!("A round {round}").as_bytes()).await;
        let at_b = sync(bd, folder, &t.pa, Hold::Respect).await;
        assert_eq!(at_b.conflicts, [NAME], "round {round}: {:?}", at_b.pull);
        let open = open_conflicts(bd, folder).await;
        assert_eq!(open.len(), 1, "round {round}: {open:?}");
        if bound(bd, folder).await == Some(b_edit) {
            shown_mine += 1;
        } else {
            shown_theirs += 1;
        }
        assert_eq!(
            open[0].ours,
            Some(b_edit),
            "round {round}: the conflict named A's edit as B's own"
        );
        folder_sync::resolve(
            bd,
            folder,
            std::slice::from_ref(&t.pa),
            &open[0],
            Side::Ours,
            "conflict copy",
        )
        .await
        .unwrap_or_else(|e| panic!("round {round}: keep mine: {e}"));
        assert_eq!(
            bound(bd, folder).await,
            Some(b_edit),
            "round {round}: keep mine kept A's edit"
        );
        assert_eq!(
            open_conflicts(bd, folder).await,
            Vec::new(),
            "round {round}"
        );
        // A takes B's choice, so the next round starts in step.
        assert!(
            sync(ad, folder, &t.pb, Hold::Respect).await.current(),
            "round {round}"
        );
    }
    assert!(
        shown_mine > 0 && shown_theirs > 0,
        "fixture: the folder showed one side in every round ({shown_mine} B, {shown_theirs} A)"
    );
}
