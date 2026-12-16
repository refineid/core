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

/// The reference renderer's streams, tilt line left out; see the
/// header of each file for its origin.
const REFERENCE_FINNISH: &str =
    include_str!("../../../test-vectors/verification-stamp-finnish.txt");
const REFERENCE_SWEDISH: &str =
    include_str!("../../../test-vectors/verification-stamp-swedish.txt");
const REFERENCE_ENGLISH: &str =
    include_str!("../../../test-vectors/verification-stamp-english.txt");
const REFERENCE_ESTONIAN: &str =
    include_str!("../../../test-vectors/verification-stamp-estonian.txt");
/// A fixture's header lines are PDF comments.
const FIXTURE_COMMENT: char = '%';
/// The tilt's rotation is the third operator line.
const TILT_LINE: usize = 2;

#[test]
fn the_operators_match_the_reference_renderer_but_for_the_tilt() {
    for (language, reference) in [
        (StampLanguage::Finnish, REFERENCE_FINNISH),
        (StampLanguage::Swedish, REFERENCE_SWEDISH),
        (StampLanguage::English, REFERENCE_ENGLISH),
        (StampLanguage::Estonian, REFERENCE_ESTONIAN),
    ] {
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
    assert_eq!(blocks[2], ENGLISH_WORDS.concat());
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
                        .replace(A_DIAERESIS_LITERAL, "\u{00C4}")
                        .replace(O_DIAERESIS_LITERAL, "\u{00D6}")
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
        2,
        "two closed, stroked rings"
    );
    assert_eq!(
        mark.matches("h\nf\nQ\n").count(),
        2,
        "two closed, filled bullets"
    );
    assert_eq!(
        mark.matches(&format!("q 1 0 0 1 {ARC_BAND_CENTRE_RADIUS:.2} 0 cm"))
            .count(),
        1
    );
    assert_eq!(mark.matches(" c\n").count(), 16, "four quarters per circle");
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
        assert_eq!(blocks.len(), 3, "two arcs and the middle");
        assert_eq!(blocks[0], top, "top arc, glyph by glyph");
        assert_eq!(blocks[1], bottom, "bottom arc, glyph by glyph");
        assert_eq!(blocks[2], middle.concat(), "middle lines in order");
    }
}

#[test]
fn the_tilt_spans_its_range_counterclockwise() {
    assert_eq!(tilt_degrees(0.0), LEAST_TILT_DEGREES);
    assert_eq!(tilt_degrees(1.0), MOST_TILT_DEGREES);
    assert_eq!(tilt_degrees(0.5), 10.0);
    for degrees in [LEAST_TILT_DEGREES, 10.0, MOST_TILT_DEGREES] {
        let mark = String::from_utf8(operators_tilted(StampLanguage::English, degrees))
            .expect("ASCII operators");
        let matrix = mark.lines().nth(2).expect("tilt line");
        let parts: Vec<&str> = matrix.split_whitespace().collect();
        assert_eq!(parts.last(), Some(&"cm"));
        let cosine: f64 = parts[0].parse().expect("cosine");
        let sine: f64 = parts[1].parse().expect("sine");
        assert!((sine.atan2(cosine).to_degrees() - degrees).abs() < 0.001);
        let placed = mark.lines().nth(1).expect("centring line");
        assert_eq!(
            placed,
            format!("1 0 0 1 {:.4} {:.4} cm", SIDE / 2.0, SIDE / 2.0)
        );
    }
}

#[test]
fn the_middle_lines_fit_the_inner_ring_and_are_centred() {
    let room = BORDER_INNER_RADIUS * 2.0 * CENTRE_WIDTH_SHARE;
    for words in [FINNISH_WORDS, SWEDISH_WORDS, ENGLISH_WORDS, ESTONIAN_WORDS] {
        let placed = centre_layout(&words);
        assert_eq!(
            placed[0].size, CENTRE_FONT_SIZE,
            "the words fit at full size"
        );
        let boxes = words.map(|word| Bounds::of(word).scaled(placed[0].size));
        let top = placed[0].y + boxes[0].max_y;
        let bottom = placed[3].y + boxes[3].min_y;
        assert!((top + bottom).abs() < 0.01, "block centred on the axis");
        for (line, bounds) in placed.iter().zip(boxes) {
            assert!((line.x + bounds.mid_x()).abs() < 0.01, "line centred");
            assert!(bounds.width() <= room);
        }
        assert!(placed.windows(2).all(|pair| pair[0].y > pair[1].y));
    }
}

#[test]
fn an_over_long_line_shrinks_every_line_to_the_room() {
    let room = BORDER_INNER_RADIUS * 2.0 * CENTRE_WIDTH_SHARE;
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
        .fold(0.0_f64, f64::max);
    assert!(
        (widest - room).abs() < 0.01,
        "the widest line fills the room"
    );
}

#[test]
fn a_box_runs_from_the_first_left_edge_to_the_last_right_edge() {
    let bounds = Bounds::of("TARKASTA");
    assert!((bounds.min_x - 16.1).abs() < 0.01);
    assert!((bounds.max_x - 5484.3).abs() < 0.5);
    assert!((bounds.min_y - -18.6).abs() < 0.01);
    assert!((bounds.max_y - 740.7).abs() < 0.01);
}

#[test]
fn only_the_texts_characters_are_representable_and_the_diaereses_are_escaped() {
    assert!(representable(FINNISH_BAND));
    assert!(!representable("Z"));
    assert!(!representable("\u{00E4}"));
    assert!(!representable("\u{2014}"), "a three-byte sequence");
    assert!(!representable("\u{1F600}"), "a four-byte sequence");
    assert!(
        !representable("A\u{00C4}\u{2014}"),
        "refused where the lead is wrong"
    );
    assert_eq!(literal('\u{00C4}'), "\\304");
    assert_eq!(literal('\u{00D6}'), "\\326");
    assert_eq!(literal('('), "\\(");
    assert_eq!(literal('A'), "A");
}
