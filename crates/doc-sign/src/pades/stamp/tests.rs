// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

/// Windows language identifiers of winnt.h: Finnish (Finland), Swedish
/// (Sweden), Swedish (Finland), Estonian (Estonia), English (United
/// States), and one the stamp does not carry, German (Germany).
const FINNISH_FINLAND: u16 = 0x040b;
const SWEDISH_SWEDEN: u16 = 0x041d;
const SWEDISH_FINLAND: u16 = 0x081d;
const ESTONIAN_ESTONIA: u16 = 0x0425;
const ENGLISH_UNITED_STATES: u16 = 0x0409;
const GERMAN_GERMANY: u16 = 0x0407;

#[test]
fn the_stamp_language_follows_the_primary_language_of_the_identifier() {
    assert_eq!(
        StampLanguage::for_windows_language(FINNISH_FINLAND),
        StampLanguage::Finnish
    );
    assert_eq!(
        StampLanguage::for_windows_language(SWEDISH_SWEDEN),
        StampLanguage::Swedish
    );
    assert_eq!(
        StampLanguage::for_windows_language(SWEDISH_FINLAND),
        StampLanguage::Swedish
    );
    assert_eq!(
        StampLanguage::for_windows_language(ESTONIAN_ESTONIA),
        StampLanguage::Estonian
    );
    assert_eq!(
        StampLanguage::for_windows_language(ENGLISH_UNITED_STATES),
        StampLanguage::English
    );
    assert_eq!(
        StampLanguage::for_windows_language(GERMAN_GERMANY),
        StampLanguage::English
    );
}
use super::{
    A_DIAERESIS_LITERAL, ARC_BAND_CENTRE_RADIUS, BORDER_INNER_RADIUS, Bounds, CENTRE_FONT_SIZE,
    CENTRE_WIDTH_SHARE, ENGLISH_BAND, ENGLISH_WORDS, ESTONIAN_WORDS, FINNISH_BAND, FINNISH_WORDS,
    LEAST_TILT_DEGREES, MOST_TILT_DEGREES, O_DIAERESIS_LITERAL, RADIUS, SIDE, SWEDISH_BAND,
    SWEDISH_WORDS, StampLanguage, centre_layout, literal, operators, operators_tilted,
    representable, tilt_degrees,
};

#[test]
fn the_stamp_language_follows_the_language_code_of_the_locale() {
    for (locale, language) in [
        ("fi_FI.UTF-8", StampLanguage::Finnish),
        ("fi", StampLanguage::Finnish),
        ("sv_SE.UTF-8", StampLanguage::Swedish),
        ("sv_FI@euro", StampLanguage::Swedish),
        ("et_EE.UTF-8", StampLanguage::Estonian),
        ("et-EE", StampLanguage::Estonian),
        ("et", StampLanguage::Estonian),
        ("en_US.UTF-8", StampLanguage::English),
        ("fil_PH.UTF-8", StampLanguage::English),
        ("de_DE.UTF-8", StampLanguage::English),
        ("C", StampLanguage::English),
        ("POSIX", StampLanguage::English),
        ("", StampLanguage::English),
    ] {
        assert_eq!(StampLanguage::for_locale(locale), language, "{locale}");
    }
}

#[cfg(unix)]
#[test]
fn the_message_locale_is_the_first_variable_set_and_non_empty() {
    let lookup = |set: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            set.iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    for (set, language) in [
        (
            &[("LC_ALL", "sv_SE.UTF-8"), ("LANG", "fi_FI.UTF-8")][..],
            StampLanguage::Swedish,
        ),
        (
            &[("LC_ALL", ""), ("LC_MESSAGES", "fi_FI.UTF-8")][..],
            StampLanguage::Finnish,
        ),
        (&[("LANG", "sv_FI.UTF-8")][..], StampLanguage::Swedish),
        (&[("LANG", "et_EE.UTF-8")][..], StampLanguage::Estonian),
        (&[("LANG", "")][..], StampLanguage::English),
        (&[][..], StampLanguage::English),
    ] {
        assert_eq!(StampLanguage::for_message_locale(lookup(set)), language);
    }
}

/// Read a reference renderer stream fixture from `test-vectors/`.
fn reference_fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/test-vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("read verification stamp fixture")
}

/// A fixture's header lines are PDF comments.
const FIXTURE_COMMENT: char = '%';
/// The tilt's rotation is the third operator line.
const TILT_LINE: usize = 2;
const MIDDLE_TEXT_BLOCK_INDEX: usize = 2;
const EXPECTED_TEXT_BLOCK_COUNT: usize = 3;
const EXPECTED_RING_COUNT: usize = 2;
const EXPECTED_BULLET_COUNT: usize = 2;
const EXPECTED_BEZIER_SEGMENTS: usize = 16;
const LATIN_A_DIAERESIS: &str = "\u{00C4}";
const LATIN_O_DIAERESIS: &str = "\u{00D6}";
const LATIN_A_DIAERESIS_CHAR: char = '\u{00C4}';
const LATIN_O_DIAERESIS_CHAR: char = '\u{00D6}';
const LATIN_LOWER_A_DIAERESIS: &str = "\u{00E4}";
const EM_DASH: &str = "\u{2014}";
const GRINNING_FACE: &str = "\u{1F600}";
const MIXED_NON_REPRESENTABLE: &str = "A\u{00C4}\u{2014}";
const OCTAL_A_DIAERESIS: &str = "\\304";
const OCTAL_O_DIAERESIS: &str = "\\326";
const ZERO_F64: f64 = 0.0;
const HALF_F64: f64 = 0.5;
const ONE_F64: f64 = 1.0;
const TWO_F64: f64 = 2.0;
const MID_TILT_DEGREES: f64 = 10.0;
const ANGLE_TOLERANCE: f64 = 0.001;
const LAYOUT_TOLERANCE: f64 = 0.01;
const PAIR_WINDOW: usize = 2;
const LAST_CENTRE_LINE_INDEX: usize = 3;
const TARKASTA_MIN_X: f64 = 16.1;
const TARKASTA_MAX_X: f64 = 5484.3;
const TARKASTA_MAX_X_TOLERANCE: f64 = 0.5;
const TARKASTA_MIN_Y: f64 = -18.6;
const TARKASTA_MAX_Y: f64 = 740.7;

#[test]
fn the_operators_match_the_reference_renderer_but_for_the_tilt() {
    for (language, fixture_name) in [
        (StampLanguage::Finnish, "verification-stamp-finnish.txt"),
        (StampLanguage::Swedish, "verification-stamp-swedish.txt"),
        (StampLanguage::English, "verification-stamp-english.txt"),
        (StampLanguage::Estonian, "verification-stamp-estonian.txt"),
    ] {
        let reference = reference_fixture(fixture_name);
        let expected: Vec<&str> = reference
            .lines()
            .filter(|line| !line.starts_with(FIXTURE_COMMENT))
            .collect();
        let mark = text(language);
        let mut actual: Vec<&str> = mark.lines().collect();
        let tilt = actual.remove(TILT_LINE);
        assert!(tilt.ends_with(" 0 0 cm"), "{language:?} tilt line");
        assert_eq!(actual, expected, "{language:?}");
    }
}

#[test]
fn the_english_mark_carries_the_english_advice_and_no_holder_name() {
    let mark = text(StampLanguage::English);
    let blocks = text_blocks(&mark);
    assert_eq!(blocks[MIDDLE_TEXT_BLOCK_INDEX], ENGLISH_WORDS.concat());
    for word in ENGLISH_WORDS {
        assert!(mark.contains(&format!("({word}) Tj")), "{word}");
    }
    assert!(!mark.contains("Test Signer"));
    assert_eq!(
        mark.matches(" Tj").count(),
        FINNISH_BAND.chars().count() + SWEDISH_BAND.chars().count() + ENGLISH_WORDS.len(),
        "only the band glyphs and the four middle lines are text"
    );
}

fn text(language: StampLanguage) -> String {
    String::from_utf8(operators(language)).expect("ASCII operators")
}

/// The glyphs each `BT` block writes, joined back into its text.
fn text_blocks(mark: &str) -> Vec<String> {
    mark.split("BT\n")
        .skip(1)
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.strip_suffix(") Tj"))
                .filter_map(|line| line.strip_prefix('('))
                .map(|glyph| {
                    glyph
                        .replace(A_DIAERESIS_LITERAL, LATIN_A_DIAERESIS)
                        .replace(O_DIAERESIS_LITERAL, LATIN_O_DIAERESIS)
                })
                .collect::<String>()
        })
        .collect()
}

#[test]
fn the_mark_has_two_closed_rings_and_two_bullets_in_their_own_states() {
    let mark = text(StampLanguage::Finnish);
    assert!(mark.starts_with("q\n"));
    assert!(mark.ends_with("Q\n"));
    assert!(mark.contains("0.7765 0.1569 0.1569 RG 0.7765 0.1569 0.1569 rg"));
    assert!(mark.contains(&format!("{RADIUS:.2} 0.00 m")), "outer ring");
    assert!(
        mark.contains(&format!("{BORDER_INNER_RADIUS:.2} 0.00 m")),
        "inner ring"
    );
    assert_eq!(
        mark.matches("h\nS\n").count(),
        EXPECTED_RING_COUNT,
        "two closed, stroked rings"
    );
    assert_eq!(
        mark.matches("h\nf\nQ\n").count(),
        EXPECTED_BULLET_COUNT,
        "two closed, filled bullets"
    );
    assert_eq!(
        mark.matches(&format!("q 1 0 0 1 {ARC_BAND_CENTRE_RADIUS:.2} 0 cm"))
            .count(),
        1
    );
    assert_eq!(
        mark.matches(" c\n").count(),
        EXPECTED_BEZIER_SEGMENTS,
        "four quarters per circle"
    );
}

#[test]
fn the_band_carries_the_other_two_languages_and_the_middle_the_readers() {
    for (language, top, bottom, middle) in [
        (
            StampLanguage::Finnish,
            SWEDISH_BAND,
            ENGLISH_BAND,
            FINNISH_WORDS,
        ),
        (
            StampLanguage::Swedish,
            FINNISH_BAND,
            ENGLISH_BAND,
            SWEDISH_WORDS,
        ),
        (
            StampLanguage::English,
            FINNISH_BAND,
            SWEDISH_BAND,
            ENGLISH_WORDS,
        ),
        (
            StampLanguage::Estonian,
            ENGLISH_BAND,
            FINNISH_BAND,
            ESTONIAN_WORDS,
        ),
    ] {
        let blocks = text_blocks(&text(language));
        assert_eq!(
            blocks.len(),
            EXPECTED_TEXT_BLOCK_COUNT,
            "two arcs and the middle"
        );
        assert_eq!(blocks[0], top, "top arc, glyph by glyph");
        assert_eq!(blocks[1], bottom, "bottom arc, glyph by glyph");
        assert_eq!(
            blocks[MIDDLE_TEXT_BLOCK_INDEX],
            middle.concat(),
            "middle lines in order"
        );
    }
}

#[test]
fn the_tilt_spans_its_range_counterclockwise() {
    assert_eq!(tilt_degrees(ZERO_F64), LEAST_TILT_DEGREES);
    assert_eq!(tilt_degrees(ONE_F64), MOST_TILT_DEGREES);
    assert_eq!(tilt_degrees(HALF_F64), MID_TILT_DEGREES);
    for degrees in [LEAST_TILT_DEGREES, MID_TILT_DEGREES, MOST_TILT_DEGREES] {
        let mark = String::from_utf8(operators_tilted(StampLanguage::English, degrees))
            .expect("ASCII operators");
        let matrix = mark.lines().nth(TILT_LINE).expect("tilt line");
        let parts: Vec<&str> = matrix.split_whitespace().collect();
        assert_eq!(parts.last(), Some(&"cm"));
        let cosine: f64 = parts[0].parse().expect("cosine");
        let sine: f64 = parts[1].parse().expect("sine");
        assert!((sine.atan2(cosine).to_degrees() - degrees).abs() < ANGLE_TOLERANCE);
        let placed = mark.lines().nth(1).expect("centring line");
        assert_eq!(
            placed,
            format!("1 0 0 1 {:.4} {:.4} cm", SIDE / TWO_F64, SIDE / TWO_F64)
        );
    }
}

#[test]
fn the_middle_lines_fit_the_inner_ring_and_are_centred() {
    let room = BORDER_INNER_RADIUS * TWO_F64 * CENTRE_WIDTH_SHARE;
    for words in [FINNISH_WORDS, SWEDISH_WORDS, ENGLISH_WORDS, ESTONIAN_WORDS] {
        let placed = centre_layout(&words);
        assert_eq!(
            placed[0].size, CENTRE_FONT_SIZE,
            "the words fit at full size"
        );
        let boxes = words.map(|word| Bounds::of(word).scaled(placed[0].size));
        let top = placed[0].y + boxes[0].max_y;
        let bottom = placed[LAST_CENTRE_LINE_INDEX].y + boxes[LAST_CENTRE_LINE_INDEX].min_y;
        assert!(
            (top + bottom).abs() < LAYOUT_TOLERANCE,
            "block centred on the axis"
        );
        for (line, bounds) in placed.iter().zip(boxes) {
            assert!(
                (line.x + bounds.mid_x()).abs() < LAYOUT_TOLERANCE,
                "line centred"
            );
            assert!(bounds.width() <= room);
        }
        assert!(
            placed
                .windows(PAIR_WINDOW)
                .all(|pair| pair[0].y > pair[1].y)
        );
    }
}

#[test]
fn an_over_long_line_shrinks_every_line_to_the_room() {
    let room = BORDER_INNER_RADIUS * TWO_F64 * CENTRE_WIDTH_SHARE;
    let words = ["MMMMMMMMMMMMMMMM", "CHECK", "DOCUMENT", "SIGNATURE"];
    let placed = centre_layout(&words);
    let size = placed[0].size;
    assert!(size < CENTRE_FONT_SIZE);
    assert!(
        placed
            .iter()
            .all(|line| (line.size - size).abs() < f64::EPSILON)
    );
    let widest = words
        .map(|word| Bounds::of(word).scaled(size).width())
        .into_iter()
        .fold(ZERO_F64, f64::max);
    assert!(
        (widest - room).abs() < LAYOUT_TOLERANCE,
        "the widest line fills the room"
    );
}

#[test]
fn a_box_runs_from_the_first_left_edge_to_the_last_right_edge() {
    let bounds = Bounds::of("TARKASTA");
    assert!((bounds.min_x - TARKASTA_MIN_X).abs() < LAYOUT_TOLERANCE);
    assert!((bounds.max_x - TARKASTA_MAX_X).abs() < TARKASTA_MAX_X_TOLERANCE);
    assert!((bounds.min_y - TARKASTA_MIN_Y).abs() < LAYOUT_TOLERANCE);
    assert!((bounds.max_y - TARKASTA_MAX_Y).abs() < LAYOUT_TOLERANCE);
}

#[test]
fn only_the_texts_characters_are_representable_and_the_diaereses_are_escaped() {
    assert!(representable(FINNISH_BAND));
    assert!(!representable("Z"));
    assert!(!representable(LATIN_LOWER_A_DIAERESIS));
    assert!(!representable(EM_DASH), "a three-byte sequence");
    assert!(!representable(GRINNING_FACE), "a four-byte sequence");
    assert!(
        !representable(MIXED_NON_REPRESENTABLE),
        "refused where the lead is wrong"
    );
    assert_eq!(literal(LATIN_A_DIAERESIS_CHAR), OCTAL_A_DIAERESIS);
    assert_eq!(literal(LATIN_O_DIAERESIS_CHAR), OCTAL_O_DIAERESIS);
    assert_eq!(literal('('), "\\(");
    assert_eq!(literal('A'), "A");
}
