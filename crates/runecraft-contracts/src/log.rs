//! The diagnostic log's contract: what a crate needs to write a record without naming the log that keeps it.
//!
//! - [`Level`]: the six levels, in order.
//! - [`AreaKey`]: an area's place in a level word, registered once by the application (`word` is the application's
//!   static level word, `nibble` the area's 4 bits in it). [`AreaKey::enabled`] is one relaxed load and a compare,
//!   inlined, with no lookup: realtime-safe.
//! - [`Area`], [`Event`] and [`Vocab`]: an area's id, a realtime row, and the application's words (the log names none
//!   of its own).
//! - [`Record`] and [`Value`]: one non-realtime record, its correlation id explicit data (never thread state).
//! - [`LogSink`]: where records go; [`NullSink`] drops them.
//! - [`RtEvent`]: the fixed 64-byte realtime record a realtime thread pushes into its ring.
//! - [`MAX_CORR_BYTES`] and [`corr_ok`]: the correlation id's grammar, checked at every hop.

use alloc::borrow::Cow;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
#[cfg(target_has_atomic = "64")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicU32, Ordering};

/// The levels, in order: a site at level `l` is on when its area's level is `>= l`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Level {
    /// Nothing is written.
    Off = 0,
    /// A failure.
    Error = 1,
    /// Something unexpected that was handled.
    Warn = 2,
    /// A notable event of normal operation.
    Info = 3,
    /// Detail for diagnosis.
    Debug = 4,
    /// Every step, including the realtime records.
    Trace = 5,
}

/// Every level, in order: `LEVELS[l as usize] == l`.
pub const LEVELS: [Level; 6] = [
    Level::Off,
    Level::Error,
    Level::Warn,
    Level::Info,
    Level::Debug,
    Level::Trace,
];

impl Level {
    /// The level's word in the level grammar and in a record (`off`, `error`, ... `trace`).
    pub fn name(self) -> &'static str {
        match self {
            Level::Off => "off",
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        }
    }

    /// The level a word names ([`Level::name`]'s inverse); `None` for any other word.
    pub fn from_name(s: &str) -> Option<Level> {
        LEVELS.iter().copied().find(|l| l.name() == s)
    }

    /// The level of a byte (0 to 5); `None` past 5.
    pub fn from_u8(v: u8) -> Option<Level> {
        LEVELS.get(v as usize).copied()
    }
}

/// The longest correlation id (bytes).
pub const MAX_CORR_BYTES: usize = 64;

/// The correlation id's grammar, the one every hop checks: 1..=[`MAX_CORR_BYTES`] bytes of `[A-Za-z0-9._:-]`.
/// Nothing in it needs JSON escaping.
pub fn corr_ok(corr: &str) -> bool {
    !corr.is_empty()
        && corr.len() <= MAX_CORR_BYTES
        && corr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A 64-bit level word split across two [`AtomicU32`] halves for 32-bit MCU targets without 64-bit atomics.
///
/// Each 4-bit area nibble resides wholly within either `lo` (nibbles `0..8`) or `hi` (nibbles `8..16`), so an
/// [`AreaKey::enabled`] check remains a single tear-free 32-bit relaxed load.
#[derive(Debug)]
pub struct AtomicLevelWord32 {
    lo: AtomicU32,
    hi: AtomicU32,
}

impl AtomicLevelWord32 {
    /// Creates a 64-bit level word initialized to `v`.
    pub const fn new(v: u64) -> Self {
        Self {
            lo: AtomicU32::new(v as u32),
            hi: AtomicU32::new((v >> 32) as u32),
        }
    }

    /// Loads the combined 64-bit level word.
    #[inline]
    pub fn load(&self, order: Ordering) -> u64 {
        let lo = self.lo.load(order) as u64;
        let hi = self.hi.load(order) as u64;
        (hi << 32) | lo
    }

    /// Stores `v` across the two 32-bit halves.
    #[inline]
    pub fn store(&self, v: u64, order: Ordering) {
        self.lo.store(v as u32, order);
        self.hi.store((v >> 32) as u32, order);
    }

    #[cfg_attr(target_has_atomic = "64", allow(dead_code))]
    #[inline(always)]
    const fn half_and_shift(&self, nibble: u8) -> (&AtomicU32, u8) {
        assert!(nibble < 16, "an area is a nibble");
        if nibble < 8 {
            (&self.lo, nibble * 4)
        } else {
            (&self.hi, nibble * 4)
        }
    }
}

/// Platform atomic backing for a 16-nibble [`AreaKey`] level word (`AtomicU64` where 64-bit atomics exist,
/// [`AtomicLevelWord32`] on 32-bit MCUs).
#[cfg(target_has_atomic = "64")]
pub type LevelWord = AtomicU64;

/// Platform atomic backing for a 16-nibble [`AreaKey`] level word ([`AtomicLevelWord32`] on 32-bit MCUs without
/// 64-bit atomics).
#[cfg(not(target_has_atomic = "64"))]
pub type LevelWord = AtomicLevelWord32;

/// An area's place in a level word: the word (a static the application owns) and the area's nibble (0 to 15) in it.
/// Copy, two words; checking it reads the word once.
#[derive(Clone, Copy, Debug)]
pub struct AreaKey {
    #[cfg(target_has_atomic = "64")]
    word: &'static AtomicU64,
    #[cfg(not(target_has_atomic = "64"))]
    word: &'static AtomicU32,
    shift: u8,
}

impl AreaKey {
    /// The area at `nibble` (0 to 15; a larger nibble fails to compile in a const, panics otherwise) of `word`.
    #[cfg(target_has_atomic = "64")]
    pub const fn new(word: &'static AtomicU64, nibble: u8) -> AreaKey {
        assert!(nibble < 16, "an area is a nibble");
        AreaKey {
            word,
            shift: nibble * 4,
        }
    }

    /// The area at `nibble` (0 to 15; a larger nibble fails to compile in a const, panics otherwise) of `word`.
    #[cfg(not(target_has_atomic = "64"))]
    pub const fn new(word: &'static AtomicLevelWord32, nibble: u8) -> AreaKey {
        let (half, shift) = word.half_and_shift(nibble);
        AreaKey { word: half, shift }
    }

    /// Whether a site of this area at `level` is on. One relaxed load and a compare: realtime-safe.
    #[cfg(target_has_atomic = "64")]
    #[inline(always)]
    pub fn enabled(self, level: Level) -> bool {
        ((self.word.load(Ordering::Relaxed) >> (self.shift as u32)) & 0xF) >= level as u64
    }

    /// Whether a site of this area at `level` is on. One relaxed load and a compare: realtime-safe.
    #[cfg(not(target_has_atomic = "64"))]
    #[inline(always)]
    pub fn enabled(self, level: Level) -> bool {
        ((self.word.load(Ordering::Relaxed) >> ((self.shift & 31) as u32)) & 0xF) >= level as u32
    }

    /// The area's nibble in the level word.
    #[inline(always)]
    pub const fn nibble(self) -> u8 {
        self.shift / 4
    }
}

/// An area (a level word's nibble, 0 to 15): a generic id. Which word names it is the application's [`Vocab`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Area(u8);

/// Every area, in nibble order.
pub const AREAS: [Area; 16] = {
    let mut a = [Area(0); 16];
    let mut i = 0;
    while i < 16 {
        a[i] = Area(i as u8);
        i += 1;
    }
    a
};

impl Area {
    /// The area's nibble in the level word, as a realtime record carries it.
    #[inline(always)]
    pub const fn id(self) -> u8 {
        self.0
    }

    /// The area of nibble `v`; `None` past 15.
    pub fn from_u8(v: u8) -> Option<Area> {
        AREAS.get(v as usize).copied()
    }

    /// The area of nibble `v` (0 to 15; a larger `v` fails to compile in a const).
    pub const fn from_u8_const(v: u8) -> Area {
        assert!(v < 16, "an area is a nibble");
        Area(v)
    }
}

/// One row of an application's realtime event table: the record's name, area, level and field names. A realtime
/// record's `code` is the row's index.
#[derive(Debug)]
pub struct Event {
    /// The record's name.
    pub name: &'static str,
    /// The area whose level decides whether the record is written.
    pub area: Area,
    /// The record's level.
    pub level: Level,
    /// The names of the record's fields, in the order of [`RtEvent::a`] (at most 5).
    pub fields: &'static [&'static str],
}

/// The application's words for its log: everything a log writes that is not a value. A log names nothing of its own;
/// it reads these. Built with the `const fn` builder (so a `static` can hold one), checked with [`Vocab::check`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Vocab {
    /// The 16 areas' words, by nibble: the level grammar's, `describe`'s and a record's `area`.
    pub areas: [&'static str; 16],
    /// The area of the log's own records (session start and end, level changes, drops).
    pub meta_area: Area,
    /// The realtime rows; a realtime record's `code` indexes this table.
    pub events: &'static [Event],
    /// The lab folder below `Library/Logs` (None: this process never makes a folder of its own).
    pub folder: Option<&'static str>,
    /// The launch levels' environment variable, read at start and passed to a child.
    pub env_levels: &'static str,
    /// The salt's environment variable, the same.
    pub env_salt: &'static str,
    /// The drainer thread's name (a record's `thread` for the log's own records).
    pub thread: &'static str,
    /// The prefix of the log's own stderr lines (`<tag>: ...`).
    pub tag: &'static str,
    /// Before a component's echoed record on stderr (`<comp_prefix><comp>: {json}`).
    pub comp_prefix: &'static str,
}

impl Vocab {
    /// The words of the areas, the meta area and the realtime rows; every other field has a neutral default until a
    /// `with_*` call sets it.
    pub const fn new(
        areas: [&'static str; 16],
        meta_area: Area,
        events: &'static [Event],
    ) -> Vocab {
        Vocab {
            areas,
            meta_area,
            events,
            folder: None,
            env_levels: "LOG",
            env_salt: "LOG_SALT",
            thread: "log",
            tag: "log",
            comp_prefix: "",
        }
    }

    /// The same words with the process's own log folder below `Library/Logs`.
    pub const fn with_folder(mut self, folder: &'static str) -> Vocab {
        self.folder = Some(folder);
        self
    }

    /// The same words with the environment variables of the launch levels and the salt.
    pub const fn with_env(mut self, levels: &'static str, salt: &'static str) -> Vocab {
        self.env_levels = levels;
        self.env_salt = salt;
        self
    }

    /// The same words with the drainer thread's name, the stderr tag and the echo prefix.
    pub const fn with_stderr(
        mut self,
        thread: &'static str,
        tag: &'static str,
        comp_prefix: &'static str,
    ) -> Vocab {
        self.thread = thread;
        self.tag = tag;
        self.comp_prefix = comp_prefix;
        self
    }

    /// Whether these words keep the level grammar whole: 16 distinct, non-empty words of `[a-z0-9]` (a `,`, an `=`,
    /// a space or a capital would change what a level spec means), and every event's area a nibble. Usable in a
    /// `const` block, so a bad table fails to compile.
    pub const fn check(&self) -> Result<(), &'static str> {
        if let Err(e) = check_words(&self.areas) {
            return Err(e);
        }
        if self.meta_area.0 >= 16 {
            return Err("the meta area is not a nibble");
        }
        let mut e = 0;
        while e < self.events.len() {
            if self.events[e].area.0 >= 16 {
                return Err("an event's area is not a nibble");
            }
            e += 1;
        }
        Ok(())
    }

    /// The word of `a`.
    pub fn area_name(&self, a: Area) -> &'static str {
        self.areas[a.0 as usize]
    }

    /// The area named `word`.
    pub fn area(&self, word: &str) -> Option<Area> {
        AREAS.iter().copied().find(|a| self.area_name(*a) == word)
    }
}

/// [`Vocab::check`]'s rule for the 16 area words alone, over borrowed words, so a candidate set is judged before
/// anything of it is kept: 16 distinct, non-empty words of `[a-z0-9]` (a `,`, an `=`, a space or a capital would
/// change what a level spec means).
pub const fn check_words(areas: &[&str; 16]) -> Result<(), &'static str> {
    let mut i = 0;
    while i < 16 {
        let w = areas[i].as_bytes();
        if w.is_empty() {
            return Err("an empty area word");
        }
        let mut k = 0;
        while k < w.len() {
            let b = w[k];
            if !(b.is_ascii_lowercase() || b.is_ascii_digit()) {
                return Err("an area word with a byte outside [a-z0-9]");
            }
            k += 1;
        }
        let mut j = 0;
        while j < i {
            if eq(areas[j].as_bytes(), w) && !cfg!(mutant_vocab_unchecked) {
                return Err("two areas with one word");
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

const fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// A field value of a non-realtime record.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// An unsigned integer.
    U64(u64),
    /// A signed integer.
    I64(i64),
    /// A float (a non-finite one is written as `null`).
    F64(f64),
    /// A boolean.
    Bool(bool),
    /// A text written as it is.
    Str(String),
    /// JSON `null`.
    Null,
    /// A name or path from the user's document: the sink writes its keyed hash, never the text.
    Hashed(String),
}

macro_rules! value_from {
    ($($t:ty => $v:ident as $c:ty),* $(,)?) => {
        $(impl From<$t> for Value {
            fn from(x: $t) -> Value {
                Value::$v(x as $c)
            }
        })*
    };
}
value_from!(u8 => U64 as u64, u16 => U64 as u64, u32 => U64 as u64, u64 => U64 as u64, usize => U64 as u64,
    i8 => I64 as i64, i16 => I64 as i64, i32 => I64 as i64, i64 => I64 as i64, isize => I64 as i64,
    f32 => F64 as f64, f64 => F64 as f64);

impl From<bool> for Value {
    fn from(x: bool) -> Value {
        Value::Bool(x)
    }
}
impl From<&str> for Value {
    fn from(x: &str) -> Value {
        Value::Str(x.to_string())
    }
}
impl From<String> for Value {
    fn from(x: String) -> Value {
        Value::Str(x)
    }
}
impl From<&String> for Value {
    fn from(x: &String) -> Value {
        Value::Str(x.clone())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(x: Option<T>) -> Value {
        x.map_or(Value::Null, Into::into)
    }
}

/// One non-realtime record, as the writer hands it to a sink. The sink adds the time, the thread and anything else
/// it stamps; `corr` is the correlation id of the request the record was written for (None: none).
#[derive(Clone, Debug)]
pub struct Record<'a> {
    /// The record's level.
    pub level: Level,
    /// The record's area.
    pub area: AreaKey,
    /// The message.
    pub msg: Cow<'static, str>,
    /// The named field values, in the order written.
    pub fields: Vec<(&'static str, Value)>,
    /// The correlation id of the request it was written for.
    pub corr: Option<&'a str>,
}

/// Where records go. Called on the writer's own (non-realtime) thread after its [`AreaKey::enabled`] check; it must
/// never block for long (a full queue drops).
pub trait LogSink: Send + Sync {
    /// Takes one record (the sink copies what it keeps).
    fn record(&self, r: &Record<'_>);
}

impl core::fmt::Debug for dyn LogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("dyn LogSink")
    }
}

/// A sink that drops every record.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl LogSink for NullSink {
    fn record(&self, _: &Record<'_>) {}
}

/// One realtime record: exactly 64 bytes, `Copy`, no pointer. A realtime thread fills it and pushes it into its own
/// ring; the reader looks `code` up in the application's event table and formats the line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RtEvent {
    /// Host clock ticks at the event.
    pub mono: u64,
    /// A row of the application's event table.
    pub code: u16,
    /// The record's area nibble.
    pub area: u8,
    /// The record's level ([`Level`] as a byte).
    pub level: u8,
    /// This ring's own sequence number (a gap is a drop).
    pub seq: u32,
    /// The 64-bit hash of the correlation id, 0 for none.
    pub corr: u64,
    /// The event's fields, named by its row.
    pub a: [u64; 5],
}

const _: () = {
    assert!(core::mem::size_of::<RtEvent>() == 64);
    assert!(core::mem::align_of::<RtEvent>() == 8);
    assert!(core::mem::offset_of!(RtEvent, mono) == 0);
    assert!(core::mem::offset_of!(RtEvent, code) == 8);
    assert!(core::mem::offset_of!(RtEvent, area) == 10);
    assert!(core::mem::offset_of!(RtEvent, level) == 11);
    assert!(core::mem::offset_of!(RtEvent, seq) == 12);
    assert!(core::mem::offset_of!(RtEvent, corr) == 16);
    assert!(core::mem::offset_of!(RtEvent, a) == 24);
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};

    static WORD: LevelWord = LevelWord::new(0x2222_2222_2222_2222);
    static WORD32: AtomicLevelWord32 = AtomicLevelWord32::new(0x5432_1054_3210_5432);

    #[test]
    fn an_area_key_reads_its_nibble_of_the_word() {
        let k = AreaKey::new(&WORD, 6);
        assert_eq!(k.nibble(), 6);
        assert!(k.enabled(Level::Warn) && k.enabled(Level::Error) && k.enabled(Level::Off));
        assert!(!k.enabled(Level::Info));
        WORD.store(0x2252_2222_2222_2222, Ordering::Relaxed);
        assert!(AreaKey::new(&WORD, 13).enabled(Level::Trace));
        assert!(!AreaKey::new(&WORD, 12).enabled(Level::Info));
        assert!(!AreaKey::new(&WORD, 14).enabled(Level::Trace));
    }

    #[test]
    fn levels_and_corr_keep_their_words() {
        for (i, l) in LEVELS.iter().enumerate() {
            assert_eq!(*l as usize, i);
            assert_eq!(Level::from_name(l.name()), Some(*l));
            assert_eq!(Level::from_u8(i as u8), Some(*l));
        }
        assert_eq!(Level::from_u8(6), None);
        assert!(corr_ok("r:7") && corr_ok("i-42.a_b") && corr_ok(&"x".repeat(MAX_CORR_BYTES)));
        assert!(!corr_ok("") && !corr_ok("a b") && !corr_ok(&"x".repeat(MAX_CORR_BYTES + 1)));
        assert!(!corr_ok("\u{fc}"));
    }

    static NO_EVENTS: [Event; 0] = [];
    const WORDS: [&str; 16] = [
        "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13",
        "a14", "a15",
    ];

    #[test]
    fn a_vocabulary_that_breaks_the_grammar_is_refused() {
        let ok = Vocab::new(WORDS, Area::from_u8_const(1), &NO_EVENTS);
        assert_eq!(ok.check(), Ok(()));
        assert_eq!(ok.area_name(Area::from_u8_const(11)), "a11");
        assert_eq!(ok.area("a11"), Some(Area::from_u8_const(11)));
        assert_eq!(ok.area("A11"), None);
        for (bad, why) in [
            ("a1", "two areas with one word"),
            ("", "an empty area word"),
            ("a,b", "an area word with a byte outside [a-z0-9]"),
            ("a=b", "an area word with a byte outside [a-z0-9]"),
            ("Host", "an area word with a byte outside [a-z0-9]"),
            ("a b", "an area word with a byte outside [a-z0-9]"),
        ] {
            let mut w = WORDS;
            w[7] = bad;
            assert_eq!(
                Vocab::new(w, Area::from_u8_const(1), &NO_EVENTS).check(),
                Err(why),
                "{bad:?}"
            );
        }
        let v = Vocab::new(WORDS, Area::from_u8_const(1), &NO_EVENTS)
            .with_folder("F")
            .with_env("E", "S")
            .with_stderr("t", "g", "p-");
        assert_eq!(
            (
                v.folder,
                v.env_levels,
                v.env_salt,
                v.thread,
                v.tag,
                v.comp_prefix
            ),
            (Some("F"), "E", "S", "t", "g", "p-")
        );
        assert_eq!(Area::from_u8(16), None);
        assert_eq!(AREAS[15].id(), 15);
    }

    #[test]
    fn the_null_sink_takes_anything() {
        let r = Record {
            level: Level::Warn,
            area: AreaKey::new(&WORD, 0),
            msg: "x".into(),
            fields: vec![("n", 1u64.into()), ("s", Value::Hashed("a".into()))],
            corr: Some("r:1"),
        };
        let s: &dyn LogSink = &NullSink;
        s.record(&r);
        assert_eq!(format!("{s:?}"), "dyn LogSink");
    }

    #[test]
    fn atomic_level_word_32_splits_and_reads_all_sixteen_nibbles() {
        assert_eq!(WORD32.load(Ordering::Relaxed), 0x5432_1054_3210_5432);
        for nibble in 0u8..16 {
            let (half, shift) = WORD32.half_and_shift(nibble);
            assert_eq!(shift / 4, nibble);
            let raw = (half.load(Ordering::Relaxed) >> ((shift & 31) as u32)) & 0xF;
            let expected = ((0x5432_1054_3210_5432u64 >> (nibble as u32 * 4)) & 0xF) as u32;
            assert_eq!(raw, expected, "nibble {nibble}");
        }
        WORD32.store(0x1234_5678_9ABC_DEF0, Ordering::Relaxed);
        assert_eq!(WORD32.load(Ordering::Relaxed), 0x1234_5678_9ABC_DEF0);
    }
}
