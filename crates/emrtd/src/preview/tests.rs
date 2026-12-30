// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Bgra, OPAQUE, Preview};
const HALF: u8 = OPAQUE / 2;
const fn grey(v: u8) -> Bgra {
    Bgra {
        blue: v,
        green: v,
        red: v,
        alpha: OPAQUE,
    }
}
const WHITE: Bgra = grey(OPAQUE);
const BLACK: Bgra = grey(0);

#[test]
fn only_a_display_copy_loses_paper() {
    let source = [WHITE, BLACK, grey(HALF)];
    for ink in [WHITE, BLACK] {
        let mut copy = source;
        assert!(Preview::new(&mut copy, 1, 1).is_none());
        let width = copy.len();
        Preview::new(&mut copy, width, 1)
            .expect("row")
            .signature(ink);
        assert_eq!(copy[0].alpha, 0);
        assert!(copy[1] == ink);
        let [_, _, edge] = copy;
        assert!(edge == ink.masked(OPAQUE - HALF));
        assert!(Preview::new(&mut copy, width, 1).is_none());
    }
    assert!(source[0] == WHITE);
}

#[test]
fn preserve_enclosed_and_colored_pixels_even_on_a_bordered_scan() {
    const SIDE: usize = 60;
    const GREY: u8 = 195;
    const CENTER: usize = SIDE / 2;
    const FACE: usize = 5;
    let mut photo = [BLACK; SIDE * SIDE];
    for y in 1..SIDE - 1 {
        for x in 1..SIDE - 1 {
            if y.abs_diff(CENTER) > FACE || x.abs_diff(CENTER) > FACE {
                photo[y * SIDE + x] = grey(GREY);
            }
        }
    }
    let center = CENTER * SIDE + CENTER;
    photo[center] = WHITE;
    let color = Bgra { blue: 0, ..WHITE };
    // A coloured mark on the detached frame is noise. A coloured pixel
    // touching the portrait still belongs to the foreground.
    photo[SIDE + 1] = color;
    photo[center + FACE] = color;
    photo[0] = WHITE;
    Preview::new(&mut photo, SIDE, SIDE)
        .expect("photo")
        .portrait();
    assert!(photo[0].alpha == 0 && photo[SIDE + 1].alpha == 0);
    assert!(photo[center] == WHITE && photo[center + FACE] == color);
    assert_eq!(photo[SIDE + CENTER].alpha, 0);
}

#[test]
fn remove_white_spill_without_erasing_fine_hair_or_inner_highlights() {
    // At the left, a dark strand at half coverage over white. At the
    // right, a pale tinted compression artefact in front of a white fleck.
    const HAIR: Bgra = grey(35);
    const MIXED: Bgra = grey(145);
    const TINT: Bgra = Bgra {
        blue: 230,
        green: 238,
        ..WHITE
    };
    let row = [WHITE, MIXED, HAIR, HAIR, HAIR, HAIR, TINT, WHITE];
    let width = row.len();
    let mut scan = [
        row,
        [WHITE, MIXED, HAIR, WHITE, HAIR, WHITE, TINT, WHITE],
        row,
    ];
    let height = scan.len();
    Preview::new(scan.as_flattened_mut(), width, height)
        .expect("scan")
        .portrait();
    let [left, blend, strand, highlight, solid, fleck, fringe, right] = scan[1];
    assert_eq!(left.alpha, 0);
    assert_eq!(right.alpha, 0);
    assert_eq!(blend.alpha, HALF);
    // Removing the original white gives the same appearance as painting
    // a half-covered strand directly on the new surface.
    assert!(blend == HAIR.masked(blend.alpha));
    assert!(strand == HAIR && highlight == WHITE && solid == HAIR);
    assert_eq!(fleck.alpha, 0);
    assert!(fringe.alpha < blend.alpha && fringe.red < HAIR.red);
}

#[test]
fn edge_matte_is_symmetric_and_premultiplied_on_grey_paper() {
    const SIDE: usize = 40;
    const PAPER: Bgra = grey(205);
    const EDGE: Bgra = Bgra {
        red: 160,
        blue: 130,
        green: 145,
        alpha: OPAQUE,
    };
    const HAIR: Bgra = Bgra {
        red: 115,
        blue: 55,
        green: 85,
        alpha: OPAQUE,
    };
    const CENTER: usize = SIDE / 2;
    let mut scan = [PAPER; SIDE * SIDE];
    for row in scan.as_chunks_mut::<SIDE>().0 {
        row[CENTER - 1..=CENTER + 1].copy_from_slice(&[EDGE, HAIR, EDGE]);
    }
    Preview::new(&mut scan, SIDE, SIDE)
        .expect("scan")
        .portrait();
    for row in scan.as_chunks::<SIDE>().0 {
        let edge = row[CENTER - 1];
        assert!(row[CENTER] == HAIR && edge == row[CENTER + 1]);
        assert_eq!(edge.alpha, HALF);
        assert!(edge == HAIR.masked(edge.alpha));
    }
    assert!(
        scan.iter()
            .all(|p| p.blue.max(p.green).max(p.red) <= p.alpha)
    );
}

#[test]
fn remove_measured_paper_between_strands_but_keep_inner_highlights() {
    const SIDE: usize = 160;
    const HAIR: Bgra = grey(32);
    const CENTER: usize = SIDE / 2;
    const OUTLINE: usize = SIDE / 4;
    const GAP: usize = OUTLINE + 3;
    const STRAND: usize = OUTLINE - 1;
    const TIP: usize = STRAND - 1;
    const SPECK: usize = TIP - 1;
    let mut scan = [[WHITE; SIDE]; SIDE];
    for row in &mut scan {
        row[OUTLINE..SIDE - OUTLINE].fill(HAIR);
    }
    const SKIN: Bgra = Bgra {
        red: 252,
        green: 217,
        blue: 198,
        alpha: OPAQUE,
    };
    scan[CENTER][GAP] = WHITE;
    scan[CENTER + 1][GAP] = SKIN;
    // A diagonal connection counts. The matching speck has no path
    // back to the portrait.
    scan[CENTER][STRAND] = HAIR;
    scan[CENTER - 1][TIP] = HAIR;
    scan[CENTER + 1][SPECK] = HAIR;
    scan[CENTER][CENTER] = WHITE;
    Preview::new(scan.as_flattened_mut(), SIDE, SIDE)
        .expect("portrait")
        .portrait();
    assert_eq!(scan[CENTER][GAP].alpha, 0);
    assert!(scan[CENTER + 1][GAP] == SKIN);
    assert!(scan[CENTER - 1][TIP] == HAIR);
    assert_eq!(scan[CENTER + 1][SPECK].alpha, 0);
    assert!(scan[CENTER][GAP - 1] == HAIR && scan[CENTER][GAP + 1] == HAIR);
    assert!(scan[CENTER][CENTER] == WHITE);
}

#[test]
fn remove_a_detached_patch_even_if_it_has_its_own_interior() {
    const SIDE: usize = 160;
    const CENTER: usize = SIDE / 2;
    const MARGIN: usize = SIDE / 4;
    const PATCH: usize = MARGIN / 2;
    let mut scan = [[WHITE; SIDE]; SIDE];
    for row in &mut scan {
        row[MARGIN..SIDE - MARGIN].fill(BLACK);
    }
    for row in &mut scan[CENTER..CENTER + PATCH] {
        row[PATCH..MARGIN].fill(BLACK);
        row[MARGIN - 1] = WHITE;
    }
    Preview::new(scan.as_flattened_mut(), SIDE, SIDE)
        .expect("portrait")
        .portrait();
    for row in scan {
        assert!(row[..MARGIN].iter().all(|pixel| pixel.alpha == 0));
        assert!(
            row[MARGIN..SIDE - MARGIN]
                .iter()
                .all(|pixel| *pixel == BLACK)
        );
    }
}
