//! The unit of the estimate: the base 2 logarithm of a number of guesses, in sixteenths of a bit,
//! so that the estimate is integer arithmetic and the same on every machine.

/// A base 2 logarithm of guesses, in sixteenths of a bit.
pub(super) type Cost = u32;

/// One bit.
pub(super) const BIT: Cost = 16;

/// log2 of `count`, linear between powers of two: at most 0.09 bit below the logarithm, before the
/// sixteenth it is rounded down to.
pub(super) const fn log2(count: u32) -> Cost {
    let whole = count.ilog2();
    let sixteenths = ((count as u64 * BIT as u64) >> whole) as Cost - BIT;
    whole * BIT + sixteenths
}
