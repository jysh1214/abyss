//! Half precision (IEEE 754 binary16): conversions to and from `f64`. Every half is
//! a double exactly; the way back rounds to nearest, ties to even, as the machine
//! does by default.

/// The value of the half with these bits.
pub(crate) fn to_f64(h: u16) -> f64 {
    let sign = if h & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = ((h >> 10) & 31) as i32;
    let frac = (h & 0x3ff) as f64;
    match exp {
        0 => sign * frac * 2f64.powi(-24),
        31 if frac == 0.0 => sign * f64::INFINITY,
        31 => f64::NAN,
        _ => sign * (1.0 + frac / 1024.0) * 2f64.powi(exp - 15),
    }
}

/// The half nearest to `x`.
pub(crate) fn from_f64(x: f64) -> u16 {
    let bits = x.to_bits();
    let sign = ((bits >> 48) & 0x8000) as u16;
    if x.is_nan() {
        return 0x7e00;
    }
    let a = x.abs();
    if a >= 65520.0 {
        // Halfway between the largest half and the next power of two rounds up.
        return sign | 0x7c00;
    }
    if a < 2f64.powi(-25) {
        return sign;
    }
    // Scale so that the unit in the last place of the result is 1, then round.
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    let e = exp.max(-14);
    let scaled = a * 2f64.powi(10 - e);
    let mut n = scaled.round_ties_even() as u32;
    let mut e = e;
    if n >= 2048 {
        n >>= 1;
        e += 1;
    }
    if e > 15 {
        return sign | 0x7c00;
    }
    if n < 1024 {
        // Subnormal (only when e is -14).
        return sign | n as u16;
    }
    sign | (((e + 15) as u16) << 10) | (n as u16 & 0x3ff)
}

/// The value of the `__bf16` with these bits: they are the upper half of a single.
pub(crate) fn bf16_to_f64(h: u16) -> f64 {
    f32::from_bits((h as u32) << 16) as f64
}

/// The `__bf16` nearest to `x`.
#[cfg(test)]
pub(crate) fn bf16_from_f64(x: f64) -> u16 {
    if x.is_nan() {
        return 0x7fc0;
    }
    // Round the double to a single with sixteen bits: first to a single the way the
    // machine would not (that could round twice), so work on the double's own bits.
    let sign = if x.is_sign_negative() { 0x8000u16 } else { 0 };
    let a = x.abs();
    if a == 0.0 {
        return sign;
    }
    // The format has 8 significant bits; its exponents are those of a single.
    let exp = ((a.to_bits() >> 52) & 0x7ff) as i32 - 1023;
    let e = exp.max(-126);
    let scaled = a * 2f64.powi(7 - e);
    let mut n = scaled.round_ties_even() as u32;
    let mut e = e;
    if n >= 256 {
        n >>= 1;
        e += 1;
    }
    if e > 127 {
        return sign | 0x7f80;
    }
    if n < 128 {
        return sign | n as u16;
    }
    sign | (((e + 127) as u16) << 7) | (n as u16 & 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bf16_is_the_upper_half_of_a_single() {
        for h in 0..=0xffffu16 {
            let x = bf16_to_f64(h);
            if !x.is_nan() {
                assert_eq!(bf16_from_f64(x), h, "{h:#06x} {x}");
            }
        }
        assert_eq!(bf16_to_f64(0x3f80), 1.0);
        assert_eq!(bf16_from_f64(1.0 + 1.0 / 256.0), 0x3f80);
        assert_eq!(bf16_from_f64(1.0 + 3.0 / 256.0), 0x3f82);
    }

    #[test]
    fn halves_round_trip() {
        for h in 0..=0xffffu16 {
            let x = to_f64(h);
            if x.is_nan() {
                assert_eq!(from_f64(x), 0x7e00);
            } else {
                assert_eq!(from_f64(x), h, "{h:#06x} {x}");
            }
        }
    }

    #[test]
    fn rounding_is_to_nearest_even() {
        assert_eq!(to_f64(0x3c00), 1.0);
        assert_eq!(to_f64(0x7bff), 65504.0);
        assert_eq!(to_f64(0x0001), 2f64.powi(-24));
        // Halfway between 1 and the next half: to the even one.
        assert_eq!(from_f64(1.0 + 2f64.powi(-11)), 0x3c00);
        assert_eq!(from_f64(1.0 + 3.0 * 2f64.powi(-11)), 0x3c02);
        assert_eq!(from_f64(65519.9), 0x7bff);
        assert_eq!(from_f64(65520.0), 0x7c00);
        assert_eq!(from_f64(65536.0), 0x7c00);
        assert_eq!(from_f64(-2f64.powi(-25)), 0x8000);
        assert_eq!(from_f64(2f64.powi(-25) * 1.5), 0x0001);
        assert_eq!(from_f64(2f64.powi(-14)), 0x0400);
        assert_eq!(from_f64(2f64.powi(-14) - 2f64.powi(-25)), 0x0400);
    }
}
