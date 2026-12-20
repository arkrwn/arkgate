//! Which endpoint of a pool gets a request, see ADR 0052, section 3:
//! power of two choices. Two endpoints are drawn at random by weight from
//! those that may be used, and the one with fewer requests in progress per
//! weight gets the request.
//!
//! The decision is a function over plain state with the random numbers
//! passed in, so that a test can drive it. No value of a client enters it.
//! It looks at each endpoint at most three times, and a pool has at most 32,
//! so its cost has a fixed ceiling. It allocates nothing. Nothing calls it
//! yet: a proxy does not start with a pool of more than one endpoint.
use super::model::MAX_ENDPOINTS;
use crate::snapshot::Result;

/// What the selection sees of one endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Its share of the requests. With 0 it is never drawn.
    pub weight: u32,
    /// Its requests in progress.
    pub busy: u32,
    /// Whether it may get a request now. Health, ejection and limits
    /// decide this before the selection runs.
    pub usable: bool,
}

impl Slot {
    /// The part of a draw that belongs to this endpoint.
    fn share(&self) -> u64 {
        if self.usable {
            u64::from(self.weight)
        } else {
            0
        }
    }
}

/// A small generator of random numbers for one thread. It decides load,
/// not access, so it is not one for secrets. This is xoshiro256++ of
/// Blackman and Vigna, with a state that splitmix64 fills from one seed.
#[derive(Clone, Debug)]
pub struct Rng([u64; 4]);

impl Rng {
    /// A generator for a seed that is known, which tests use.
    pub fn new(seed: u64) -> Self {
        let mut at = seed;
        let mut next = || {
            at = at.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = at;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Self([next(), next(), next(), next()])
    }

    /// A generator with a seed from OpenSSL, as a proxy uses it.
    pub fn seeded() -> Result<Self> {
        let mut seed = [0; 8];
        openssl::rand::rand_bytes(&mut seed)?;
        Ok(Self::new(u64::from_le_bytes(seed)))
    }

    fn next(&mut self) -> u64 {
        let s = &mut self.0;
        let result = s[0].wrapping_add(s[3]).rotate_left(23).wrapping_add(s[0]);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// A number below `bound`, by one multiplication and no division. A
    /// value is at most `bound / 2^64` more likely than another: for the
    /// largest sum of weights of a pool, 3200, that is less than 2^-52.
    fn below(&mut self, bound: u64) -> u64 {
        let wide = u128::from(self.next()) * u128::from(bound);
        u64::try_from(wide >> 64).unwrap_or(0)
    }
}

/// One endpoint, drawn by weight from those of `total` shares together.
/// `skip` is left out of the draw.
fn draw(slots: &[Slot], skip: Option<usize>, total: u64, rng: &mut Rng) -> Option<usize> {
    if total == 0 {
        return None;
    }
    let mut left = rng.below(total);
    for (index, slot) in slots.iter().enumerate() {
        if skip == Some(index) {
            continue;
        }
        let share = slot.share();
        if left < share {
            return Some(index);
        }
        left -= share;
    }
    None
}

/// The place of the endpoint that gets the next request, or nothing when
/// no endpoint may be used. The caller then refuses the request: there is
/// no endpoint of last resort.
///
/// Two different endpoints are drawn by weight. The second one wins only
/// with fewer requests in progress per weight, so without load the shares
/// are those of the weights. Only the first 32 slots are looked at, which
/// is the most that a pool has.
pub fn choose(slots: &[Slot], rng: &mut Rng) -> Option<usize> {
    let slots = slots.get(..MAX_ENDPOINTS).unwrap_or(slots);
    let total: u64 = slots.iter().map(Slot::share).sum();
    let first = draw(slots, None, total, rng)?;
    let a = slots.get(first)?;
    let second = draw(slots, Some(first), total - a.share(), rng);
    let Some((second, b)) = second.and_then(|at| Some((at, slots.get(at)?))) else {
        return Some(first);
    };
    // b.busy / b.weight < a.busy / a.weight, without a division.
    let lighter = u64::from(b.busy) * u64::from(a.weight) < u64::from(a.busy) * u64::from(b.weight);
    Some(if lighter { second } else { first })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle(weights: &[u32]) -> Vec<Slot> {
        let slot = |&weight| Slot {
            weight,
            busy: 0,
            usable: true,
        };
        weights.iter().map(slot).collect()
    }

    fn counts(slots: &[Slot], draws: u32, rng: &mut Rng) -> Vec<u32> {
        let mut counts = vec![0; slots.len()];
        for _ in 0..draws {
            counts[choose(slots, rng).unwrap()] += 1;
        }
        counts
    }

    /// Without load every endpoint gets the share of its weight. The seed
    /// is fixed, and each count is within 4 standard deviations of a
    /// binomial count around its share.
    #[test]
    fn over_a_long_run_the_shares_are_those_of_the_weights() {
        for (seed, weights) in [
            (1, &[1, 1][..]),
            (2, &[1, 2, 3, 10, 100]),
            (3, &[100, 1]),
            (4, &[1; 32]),
            (5, &[7, 0, 7, 100, 1, 1]),
        ] {
            let draws = 200_000;
            let total: f64 = weights.iter().map(|&w| f64::from(w)).sum();
            let seen = counts(&idle(weights), draws, &mut Rng::new(seed));
            for (weight, seen) in weights.iter().zip(seen) {
                let share = f64::from(*weight) / total;
                let expected = f64::from(draws) * share;
                let deviation = (expected * (1.0 - share)).sqrt();
                let off = (f64::from(seen) - expected).abs();
                assert!(
                    off <= 4.0 * deviation,
                    "{weights:?}: {weight} got {seen}, not {expected}"
                );
                assert_eq!(seen == 0, *weight == 0);
            }
        }
    }

    #[test]
    fn the_same_state_and_seed_give_the_same_choices() {
        let slots = idle(&[3, 1, 4, 1, 5, 9, 2, 6]);
        let run = |seed| -> Vec<usize> {
            let mut rng = Rng::new(seed);
            (0..200)
                .map(|_| choose(&slots, &mut rng).unwrap())
                .collect()
        };
        assert_eq!(run(7), run(7));
        assert_ne!(run(7), run(8));
        // Two generators of a proxy do not run in step.
        let (mut a, mut b) = (Rng::seeded().unwrap(), Rng::seeded().unwrap());
        let stream = |rng: &mut Rng| -> Vec<u64> { (0..4).map(|_| rng.next()).collect() };
        assert_ne!(stream(&mut a), stream(&mut b));
    }

    /// A seeded walk over states of every size: the choice is an endpoint
    /// that may be used and has a weight, or nothing when there is none.
    #[test]
    fn an_endpoint_that_may_not_be_used_is_never_chosen() {
        let mut rng = Rng::new(11);
        for round in 0..20_000 {
            let size = usize::try_from(rng.below(34)).unwrap();
            let slots: Vec<Slot> = (0..size)
                .map(|_| Slot {
                    weight: u32::try_from(rng.below(4)).unwrap() * 50,
                    busy: u32::try_from(rng.below(3)).unwrap(),
                    usable: rng.below(3) > 0,
                })
                .collect();
            let open = |s: &Slot| s.usable && s.weight > 0;
            let any = slots.iter().take(MAX_ENDPOINTS).any(open);
            match choose(&slots, &mut rng) {
                Some(at) => assert!(at < MAX_ENDPOINTS && open(&slots[at]), "{round}: {slots:?}"),
                None => assert!(!any, "{round}: {slots:?}"),
            }
        }
    }

    #[test]
    fn no_usable_endpoint_is_no_choice() {
        let mut rng = Rng::new(3);
        assert_eq!(choose(&[], &mut rng), None);
        let mut slots = idle(&[1, 100, 5]);
        slots.iter_mut().for_each(|s| s.usable = false);
        assert_eq!(choose(&slots, &mut rng), None);
        assert_eq!(choose(&idle(&[0, 0]), &mut rng), None);
        // One that is left gets every request, however busy it is.
        slots[1] = Slot {
            weight: 1,
            busy: u32::MAX,
            usable: true,
        };
        assert_eq!(counts(&slots, 1000, &mut rng), [0, 1000, 0]);
        // A slot past the size of a pool is not looked at.
        let mut long = vec![slots[0]; 40];
        long[39] = slots[1];
        assert_eq!(choose(&long, &mut rng), None);
        long[31] = slots[1];
        assert_eq!(choose(&long, &mut rng), Some(31));
    }

    #[test]
    fn of_two_endpoints_the_one_with_less_load_per_weight_wins() {
        let slot = |weight, busy| Slot {
            weight,
            busy,
            usable: true,
        };
        let mut rng = Rng::new(5);
        // Two are always compared with each other.
        assert_eq!(counts(&[slot(1, 1), slot(1, 0)], 1000, &mut rng), [0, 1000]);
        assert_eq!(
            counts(&[slot(100, 1), slot(1, 0)], 1000, &mut rng),
            [0, 1000]
        );
        // 2 of 3 is less than 1 of 1.
        assert_eq!(counts(&[slot(1, 1), slot(3, 2)], 1000, &mut rng), [0, 1000]);
        assert_eq!(counts(&[slot(1, 1), slot(3, 4)], 1000, &mut rng), [1000, 0]);
        // The same load per weight: the first that was drawn, by weight.
        let even = counts(&[slot(1, 1), slot(3, 3)], 4000, &mut rng);
        assert!((900..1100).contains(&even[0]), "{even:?}");
        // The largest numbers do not overflow.
        let full = [slot(u32::MAX, u32::MAX), slot(u32::MAX, u32::MAX - 1)];
        assert_eq!(counts(&full, 100, &mut rng), [0, 100]);
        // Among many, a busy one is chosen less often than its weight says.
        let mut slots = idle(&[1; 8]);
        slots[0].busy = 5;
        assert_eq!(counts(&slots, 8000, &mut rng)[0], 0);
    }

    /// A number below a bound is spread evenly, also for a bound that is
    /// no power of two. Fixed seed, 4 standard deviations.
    #[test]
    fn a_number_below_a_bound_is_inside_it_and_even() {
        let mut rng = Rng::new(9);
        for bound in [1, 2, 3, 7, 100, 3200] {
            let draws = 2_000 * bound;
            let mut seen = vec![0u32; usize::try_from(bound).unwrap()];
            for _ in 0..draws {
                seen[usize::try_from(rng.below(bound)).unwrap()] += 1;
            }
            let share = 1.0 / bound as f64;
            let deviation = (2_000.0 * (1.0 - share)).sqrt();
            let worst = seen.iter().map(|&n| (f64::from(n) - 2_000.0).abs());
            let worst = worst.fold(0.0, f64::max);
            // The largest of many counts lies further out than one count.
            assert!(
                worst <= 4.5 * deviation.max(1.0) || bound == 1,
                "{bound}: {worst}"
            );
        }
        assert_eq!(rng.below(0), 0);
        assert!(rng.below(u64::MAX) < u64::MAX);
    }
}
