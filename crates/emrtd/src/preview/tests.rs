// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Bgra, HALF, OPAQUE, Preview};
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
    photo[SIDE + 1] = color;
    photo[0] = WHITE;
    Preview::new(&mut photo, SIDE, SIDE)
        .expect("photo")
        .portrait();
    assert!(photo[0].alpha == 0 && photo[center] == WHITE && photo[SIDE + 1] == color);
    assert_eq!(photo[SIDE + CENTER].alpha, 0);
}
