//! ⛔ **The chunker check set, OC-1…OC-7, as known answers at THIS chunker**
//! (CONTENT v3.9, `PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-…` DRAFT 1 + Am. 1 §4).
//!
//! The fold condition is also the freeze: two code bases sharing no chunker
//! source agree on OC-6 and OC-7 byte offset by byte offset. go pins the same
//! cases in its validator (`content_chunker_oc.go`) and drives them over the
//! wire through `local/files:write`; these rows hold our producer to the values
//! **we** computed, so a change to the chunker or the blob's encoding fails here
//! before any peer runs. After the fold the chunker changes only by a new
//! `chunking` value, never by an edit to value `1` — which is what a red row
//! here means.
//!
//! The inputs name their generator, so a third implementation computes them:
//! `sha256-ctr(seed, n)` is the first `n` bytes of
//! `SHA-256(S ‖ be64(0)) ‖ SHA-256(S ‖ be64(1)) ‖ …`, `S` the seed's UTF-8
//! bytes; `zeros(n)`; `insert(base, at, b)` puts `b` before `base[at]`.

use std::sync::Arc;

use entity_content::{blob_entity_chunk_sizes, create_blob, fastcdc::gear_table};
use entity_store::{ContentStore, MemoryContentStore};
use sha2::{Digest, Sha256};

fn sha256_ctr(seed: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i: u64 = 0;
    while out.len() < n {
        let mut h = Sha256::new();
        h.update(seed.as_bytes());
        h.update(i.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        i += 1;
    }
    out.truncate(n);
    out
}

fn insert(mut base: Vec<u8>, at: usize, b: u8) -> Vec<u8> {
    base.insert(at, b);
    base
}

/// The canonical blob of `raw`: its hash as 66 hex chars, and its sizes.
fn canonical(raw: &[u8]) -> (String, Vec<u64>) {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let h = create_blob(&store, raw).unwrap();
    let blob = futures_lite_block_on(store.load(&h)).unwrap().unwrap();
    let sizes = blob_entity_chunk_sizes(&blob)
        .unwrap()
        .into_iter()
        .map(|(_, s)| s)
        .collect();
    (h.to_hex(), sizes)
}

fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn boundaries(sizes: &[u64]) -> Vec<u64> {
    sizes
        .iter()
        .scan(0u64, |at, s| {
            *at += s;
            Some(*at)
        })
        .collect()
}

/// The generator alone, so a reader can check it without a chunker:
/// `sha256-ctr("OC-6", 40)`, the first block whole and 8 bytes of the second.
#[test]
fn sha256_ctr_known_answer() {
    let got: String = sha256_ctr("OC-6", 40)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        got,
        "76eb6fe7499b4abac536a1f85eb8030862838c23be06a4812533d9e2a1cd7de8509a029be158052c"
    );
}

/// OC-1: §3.6.1's gear table, its first sixteen entries.
#[test]
fn oc_1_gear_table_first_sixteen() {
    let want: [u64; 16] = [
        0x0eb75f31aaad7868,
        0x71410e2df6814b56,
        0x34170b2c7cb60d4a,
        0x9afbce467b41173c,
        0xcd83144e8db6cfe2,
        0x28cf4868507db6fa,
        0x883404c7b5d3ad7c,
        0x08b39c177bd727db,
        0xa70d6831d632a901,
        0xbac39eadce528ec5,
        0xff877bd7ea6fbf8b,
        0x4131f4fb0fe3ef5d,
        0xc3b479ec69cc7daf,
        0x0ccc0eed773239b7,
        0xd12bd920a20b3831,
        0x2ad457fdc7a92baa,
    ];
    assert_eq!(&gear_table()[..16], &want);
}

/// OC-2…OC-5 and OC-8's input: each case's sizes and blob hash (SHA-256 home).
#[test]
fn oc_2_to_5_and_8_known_answers() {
    let cases: Vec<(&str, Vec<u8>, Vec<u64>, &str)> = vec![
        ("OC-2", Vec::new(), vec![], OC2),
        (
            "OC-3/a",
            sha256_ctr("OC-3/a/14", 262144),
            vec![262144],
            OC3A,
        ),
        (
            "OC-3/b",
            sha256_ctr("OC-3/b/10", 262145),
            vec![262145],
            OC3B,
        ),
        (
            "OC-4/a",
            sha256_ctr("OC-4/a/436876", 1048575),
            vec![1048575],
            OC4A,
        ),
        (
            "OC-4/b",
            sha256_ctr("OC-4/b/268103", 1048576),
            vec![1048576],
            OC4B,
        ),
        (
            "OC-4/c",
            sha256_ctr("OC-4/c/947419", 1048577),
            vec![1048577],
            OC4C,
        ),
        (
            "OC-4/d",
            sha256_ctr("OC-4/d/713332", 1048578),
            vec![1048577, 1],
            OC4D,
        ),
        ("OC-5/a", vec![0; 2097152], vec![2097152], OC5A),
        ("OC-5/b", vec![0; 2097153], vec![2097152, 1], OC5B),
        (
            "OC-5/c",
            vec![0; 5242880],
            vec![2097152, 2097152, 1048576],
            OC5C,
        ),
        (
            "OC-8",
            sha256_ctr("OC-8", 3145735),
            vec![1297460, 1097464, 750811],
            OC8,
        ),
    ];
    for (id, raw, sizes, hash) in cases {
        let (got, got_sizes) = canonical(&raw);
        assert_eq!(got_sizes, sizes, "{id}: sizes");
        assert_eq!(got, hash, "{id}: blob hash");
    }
}

/// ⭐ **OC-6, interop-critical: every boundary of ten MiB of seeded bytes.**
#[test]
fn oc_6_every_boundary() {
    let (got, sizes) = canonical(&sha256_ctr("OC-6", 10_485_760));
    assert_eq!(
        boundaries(&sizes),
        [1060074, 3157226, 5254378, 6391590, 7704355, 8528664, 10050204, 10485760]
    );
    assert_eq!(got, OC6);
}

/// ⭐ **OC-7: one inserted byte moves only the chunks around it.** The byte
/// lands in chunk 2, a forced `max_size` cut, so chunk 3's start moves too;
/// every other chunk is OC-6's own.
#[test]
fn oc_7_one_inserted_byte() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let base = sha256_ctr("OC-6", 10_485_760);
    let h6 = create_blob(&store, &base).unwrap();
    let h7 = create_blob(&store, &insert(base, 4_000_000, 0x5A)).unwrap();
    let chunks = |h| {
        let blob = futures_lite_block_on(store.load(h)).unwrap().unwrap();
        blob_entity_chunk_sizes(&blob).unwrap()
    };
    let (c6, c7) = (chunks(&h6), chunks(&h7));
    assert_eq!(
        boundaries(&c7.iter().map(|(_, s)| *s).collect::<Vec<_>>()),
        [1060074, 3157226, 5254378, 6391591, 7704356, 8528665, 10050205, 10485761]
    );
    for i in 0..8 {
        assert_eq!(c6[i].0 == c7[i].0, !(i == 2 || i == 3), "chunk {i}");
    }
    assert_eq!(h7.to_hex(), OC7);
}

const OC2: &str = "00be3c1af8f91cd4dfed3c44eb86d4f5247194090c81fa4dbce5febfe8897f431e";
const OC3A: &str = "00e70a8a1d138b6cf1f36ecbbb0f83b9dfbf611cd352014e2998a94fb12b23bd62";
const OC3B: &str = "00ce738a6501cd96b2c98acbc4d078c1de62dde92f837f99d7629b98048d6734fc";
const OC4A: &str = "00eb8a930e9835b9d2a6059e94209659f1a744d3f3aec0e23dc3a2de1bfe2a2185";
const OC4B: &str = "00cc1e4f76e30568d037edab0276337057b254232bb7f59c558ec16faa06420f29";
const OC4C: &str = "0017c7aa1327965a57633dc7e1eae44267250639fd5b7a2e69dfea22bec10cae9e";
const OC4D: &str = "00c375008606a32f356e84e927154051c44512055af8d0b8023bc957c55a886e87";
const OC5A: &str = "00904c6015f85386076399835adfbc15e894f0e181e79c1d4cab4f0ab2aa1c706b";
const OC5B: &str = "00b50a1889e381466c98a8368dc74fb8be7f1bb9f3e044358e04fa727f9f0a3992";
const OC5C: &str = "003d304c1a082880d0d2afb0f335dfb6b75e133f0085d285e268aec16306f1a1a7";
const OC6: &str = "00650d79e668b7b54c13af124ff8fd96c2b9764bcf6f884b9443194c3fe630a07f";
const OC7: &str = "007743d84a7351774744920eeed008d4b8c74f8a612dae0bab06a1f3eb30dc9fa9";
const OC8: &str = "0089763705bb98a716fee3e3ea338f492ebd9fa7e0fe1801674c963ff5d02656d4";
