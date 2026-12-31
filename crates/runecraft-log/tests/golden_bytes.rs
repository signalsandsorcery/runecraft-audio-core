//! Every byte this crate puts on disk, on a child's command line or environment, or accepts as a level spec, over the
//! neutral test vocabulary, against `golden_bytes.txt`: the public regression pin of the bytes. (An application's own
//! copy of this rig over its own vocabulary pins its own text; the two differ only in the vocabulary's words.)
//! Record it again with `RUNECRAFT_LOG_GOLDEN_PRINT=1`, never to make a change pass.
#[path = "common/example_vocab.rs"]
mod example_vocab;
#[path = "common/golden_rig.rs"]
mod golden_rig;
#[path = "common/scratch.rs"]
mod scratch;

const GOLDEN: &str = include_str!("golden_bytes.txt");

#[test]
fn every_byte_of_the_log_is_the_golden_one() {
    let got = golden_rig::golden_text(&example_vocab::EXAMPLE, "runecraft-log");
    if std::env::var_os("RUNECRAFT_LOG_GOLDEN_PRINT").is_some() {
        std::fs::write(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden_bytes.txt"),
            &got,
        )
        .unwrap();
        return;
    }
    golden_rig::assert_golden(&got, GOLDEN);
}
