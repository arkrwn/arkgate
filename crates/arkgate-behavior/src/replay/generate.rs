//! Seeded synthetic traffic for the replay fixtures.
//!
//! Every generator takes a fixed seed, uses [`crate::TestRng`] (SplitMix64)
//! and touches no clock and no source of randomness from the operating
//! system. The same seed therefore gives the same bytes on every run and on
//! every platform, and a fixture can be rebuilt from its generator.
//!
//! The shapes are the ones that the recorded fixtures hold: a fast and a
//! slow burst, a password spray that is too slow to fire, a stuffing run,
//! an office, an office with many typing errors, an enumeration scan with
//! its twins, a score that decays, the time edge cases, and two entities.
//! The seed only names the accounts and paths, so the fixtures stay
//! synthetic and no real value appears in one.

use std::fmt::Write;

use crate::TestRng;

/// One recorded fixture and the generator that produces it.
pub struct Fixture {
    /// The stem of the `.obs` and `.expect` files.
    pub name: &'static str,
    /// The fixed seed of the generator.
    pub seed: u64,
    /// Builds the complete `.obs` text, comments included.
    pub generate: fn(u64) -> String,
}

/// Every fixture of the replay tests, in the order of the directory.
pub const FIXTURES: [Fixture; 12] = [
    Fixture {
        name: "burst-fast",
        seed: 0x51_01,
        generate: burst_fast,
    },
    Fixture {
        name: "burst-slow",
        seed: 0x51_02,
        generate: burst_slow,
    },
    Fixture {
        name: "burst-too-slow",
        seed: 0x51_03,
        generate: burst_too_slow,
    },
    Fixture {
        name: "decay",
        seed: 0x51_04,
        generate: decay,
    },
    Fixture {
        name: "enumeration",
        seed: 0x51_05,
        generate: enumeration,
    },
    Fixture {
        name: "hysteresis",
        seed: 0x51_06,
        generate: hysteresis,
    },
    Fixture {
        name: "office-typos",
        seed: 0x51_07,
        generate: office_typos,
    },
    Fixture {
        name: "office",
        seed: 0x51_08,
        generate: office,
    },
    Fixture {
        name: "stuffing",
        seed: 0x51_09,
        generate: stuffing,
    },
    Fixture {
        name: "time",
        seed: 0x51_0a,
        generate: time,
    },
    Fixture {
        name: "two-entities",
        seed: 0x51_0b,
        generate: two_entities,
    },
    Fixture {
        name: "mixed-campaign",
        seed: 0x51_0c,
        generate: mixed_campaign,
    },
];

/// Eight hex digits from the generator, so a seed changes the synthetic
/// account and path names and nothing else.
fn tag(rng: &mut TestRng) -> String {
    format!("{:08x}", rng.next() as u32)
}

/// One loud event: 40 failed logins of one account in 4 seconds, then the
/// right password and ordinary requests.
pub fn burst_fast(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let account = format!("acct-{}", tag(&mut rng));
    let mut out = String::new();
    out.push_str(
        "# One loud event: 40 failed logins of one account in 4 seconds.\n\
         # auth-failure-burst fires once, at the tenth failure, and no stage follows.\n\
         # This is also the twin of `stuffing`: one account, so credential-stuffing\n\
         # must stay silent.\n",
    );
    let _ = writeln!(
        out,
        "t=1000 ip=typist role=login status=401 account={account} times=40 step=1"
    );
    out.push_str("# The right password at last, then ordinary requests.\n");
    let _ = writeln!(
        out,
        "t=1100 ip=typist role=login status=200 account={account}"
    );
    out.push_str("t=1200 ip=typist role=api status=200 path=/home times=5 step=100\n");
    out
}

/// A failed login every 20 seconds for 30 minutes, always the same
/// account.
pub fn burst_slow(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let account = format!("acct-{}", tag(&mut rng));
    let mut out = String::new();
    out.push_str(
        "# A failed login every 20 seconds for 30 minutes, always the same account.\n\
         # Ten fall into a window of 5 minutes, so auth-failure-burst fires once per\n\
         # bucket of 50 seconds and the auth score climbs through both stages.\n\
         # A client that kept a stale password looks exactly like this.\n",
    );
    let _ = writeln!(
        out,
        "t=0 ip=slow role=login status=401 account={account} times=90 step=200"
    );
    out
}

/// The twin of `burst-slow`: one failure per minute, which stays below
/// every threshold of this stage.
pub fn burst_too_slow(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let account = format!("acct-{}", tag(&mut rng));
    let mut out = String::new();
    out.push_str(
        "# The twin of `burst-slow`: a failed login every 60 seconds for an hour.\n\
         # At most 6 fall into a window, so nothing fires. Stage 1 does not see this\n\
         # rate: `low-and-slow` is a later stage.\n",
    );
    let _ = writeln!(
        out,
        "t=0 ip=patient role=login status=403 account={account} times=60 step=600"
    );
    out
}

/// The failures of `burst-slow` for 12 minutes, then ordinary requests
/// while the score decays and the cell goes idle.
pub fn decay(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let account = format!("acct-{}", tag(&mut rng));
    let mut out = String::new();
    out.push_str("# The failures of `burst-slow` for 12 minutes, enough for the first stage.\n");
    let _ = writeln!(
        out,
        "t=0 ip=slow role=login status=401 account={account} times=36 step=200"
    );
    out.push_str(
        "# Then ordinary requests every 2 minutes. The score halves every 10 minutes\n\
         # and the stage ends when it is at most 50.\n",
    );
    out.push_str("t=8400 ip=slow role=api status=200 times=20 step=1200\n");
    out.push_str(
        "# A cell that is not asked about is not updated: the next request after\n\
         # more than 20 minutes of silence finds a new cell.\n",
    );
    out.push_str("t=60000 ip=slow role=api status=200\n");
    out
}

/// A scanner with 150 missing paths and three twins that must stay silent.
pub fn enumeration(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let probe = tag(&mut rng);
    let favicon = tag(&mut rng);
    let old = tag(&mut rng);
    let admin = tag(&mut rng);
    let mut out = String::new();
    out.push_str("# A scanner: 150 paths that do not exist, one every 2 seconds.\n");
    let _ = writeln!(
        out,
        "t=0 ip=scanner status=404 path=/probe{probe}-* times=150 step=20"
    );
    out.push_str("# Twin 1: a crawler that asks for one missing path again and again.\n");
    let _ = writeln!(
        out,
        "t=4000 ip=crawler status=404 path=/favicon{favicon}.ico times=40 step=20"
    );
    out.push_str("# Twin 2: 10 dead links, each followed 6 times. Fewer than 15 paths.\n");
    for (t, status) in [
        (5000, 404),
        (5100, 404),
        (5200, 404),
        (5300, 405),
        (5400, 404),
        (5500, 404),
    ] {
        let _ = writeln!(
            out,
            "t={t} ip=deadlinks status={status} path=/old{old}-* times=10 step=10"
        );
    }
    out.push_str("# Twin 3: answers that are not 404 or 405 are not counted at all.\n");
    let _ = writeln!(
        out,
        "t=6200 ip=forbidden status=403 path=/admin{admin}-* times=40 step=10"
    );
    out
}

/// A busy office of 150 people with a few typing errors.
pub fn office(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let prefix = tag(&mut rng);
    let mut out = String::new();
    out.push_str(
        "# A busy office behind one address: 150 people sign in within 10 minutes,\n\
         # one every 4 seconds, and 6 of them mistype once. Nothing fires.\n",
    );
    office_body(&mut out, &prefix, 25, 7);
    out
}

/// The same office on a bad morning: every tenth person mistypes once.
pub fn office_typos(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let prefix = tag(&mut rng);
    let mut out = String::new();
    out.push_str(
        "# The same office on a bad morning: 150 people, and every tenth mistypes\n\
         # once. That is 15 failures of 15 accounts in 10 minutes, which is what\n\
         # credential-stuffing tests for, so it fires. Stage 1 has no defence here:\n\
         # the signal does not look at the successes, and `shared-networks` is a\n\
         # later stage. Four firings take the bot score into its first stage: a known\n\
         # false positive of stage 1, pinned here so that a fix shows up as a change.\n",
    );
    office_body(&mut out, &prefix, 10, 3);
    out
}

/// 150 employees, one every 40 ticks, with a typo at `number % every == at`.
fn office_body(out: &mut String, prefix: &str, every: u32, at: u32) {
    let mut t = 0u32;
    for n in 0..150u32 {
        let account = format!("emp{prefix}-{n}");
        if n % every == at {
            let _ = writeln!(
                out,
                "t={t} ip=office role=login status=401 account={account}"
            );
            t += 20;
            let _ = writeln!(
                out,
                "t={t} ip=office role=login status=200 account={account}"
            );
        } else {
            let _ = writeln!(
                out,
                "t={t} ip=office role=login status=200 account={account}"
            );
        }
        t += 40;
    }
}

/// One address with 30 accounts, two tries each, a try every 2 seconds.
pub fn stuffing(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let account = format!("u{}*", tag(&mut rng));
    let mut out = String::new();
    out.push_str(
        "# Credential stuffing: one address, 30 accounts, two tries each, a try every\n\
         # 2 seconds. Both login signals fire, auth and bot reach their first stage.\n",
    );
    let _ = writeln!(
        out,
        "t=0 ip=stuffer role=login status=401 account={account} times=30 step=20"
    );
    let _ = writeln!(
        out,
        "t=600 ip=stuffer role=login status=401 account={account} times=30 step=20"
    );
    out
}

/// The edge cases of a score, run under the policy `exact`.
pub fn hysteresis(_seed: u64) -> String {
    let mut out = String::new();
    out.push_str(
        "# Runs with the policy `exact`: a window of 1 minute, every failure is a\n\
         # sample, weight 100, half-life 1600 seconds in steps of 100 seconds, and\n\
         # one stage that enters at 125 and leaves at 62.\n\
         # `edge` fires twice: 50 at one sample, 75 at two. 125 is exactly `enter`.\n\
         # `under` fires twice with one sample each, the second when the first has\n\
         # left the window: 100 is below `enter`.\n",
    );
    out.push_str("t=0 ip=edge role=login status=401\n");
    out.push_str("t=0 ip=under role=login status=401\n");
    out.push_str("t=100 ip=edge role=login status=401\n");
    out.push_str("t=700 ip=under role=login status=401\n");
    out.push_str("# One step before a whole half-life the score of `edge` is 65: above `leave`.\n");
    out.push_str("t=15999 ip=edge role=api status=200\n");
    out.push_str("# At the half-life it is 62: exactly `leave`, and the stage ends.\n");
    out.push_str("t=16000 ip=edge role=api status=200\n");
    out
}

/// Time that jumps far forward, goes back, and reaches the last tick.
pub fn time(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let account = format!("acct-{}", tag(&mut rng));
    let mut out = String::new();
    out.push_str("# Nine failures, one short of the signal.\n");
    let _ = writeln!(
        out,
        "t=1000 ip=jumper role=login status=401 account={account} times=9 step=1"
    );
    out.push_str("# A jump of 13 years, almost to the end of the clock. The old cell is gone.\n");
    let _ = writeln!(
        out,
        "t=4294967000 ip=jumper role=login status=401 account={account}"
    );
    out.push_str(
        "# The tick goes back. The clock of the table does not: these nine count at\n\
         # the newest tick, so the tenth failure of this bucket fires.\n",
    );
    let _ = writeln!(
        out,
        "t=5 ip=jumper role=login status=401 account={account} times=9 step=1"
    );
    out.push_str("# The last tick that there is, and one more observation at it.\n");
    let _ = writeln!(
        out,
        "t=4294967295 ip=jumper role=login status=401 account={account} times=2 step=1"
    );
    out
}

/// Two addresses line by line: one stuffs credentials, one is a user who
/// signs in and works.
pub fn two_entities(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let prefix = tag(&mut rng);
    let mut out = String::new();
    out.push_str(
        "# Two addresses, line by line: one stuffs credentials, one is a user who\n\
         # signs in and works. The user's cell never sees the other's failures.\n",
    );
    for n in 0..40u32 {
        let t = n * 20;
        let _ = writeln!(
            out,
            "t={t} ip=stuffer role=login status=401 account=victim{prefix}-{n}"
        );
        if n == 0 {
            let _ = writeln!(
                out,
                "t={} ip=user role=login status=200 account=carol{prefix}",
                t + 5
            );
        } else {
            let _ = writeln!(
                out,
                "t={} ip=user role=api status=200 path=/page{prefix}-{n}",
                t + 5
            );
        }
    }
    out
}

/// A mixed campaign in one timeline: a quiet office with a few typing
/// errors, a stuffer and a scanner. It is the dataset shape of a small
/// evaluation set: several clients of different kinds at the same time.
pub fn mixed_campaign(seed: u64) -> String {
    let mut rng = TestRng(seed);
    let prefix = tag(&mut rng);
    let mut events: Vec<(u32, String)> = Vec::new();
    let mut at = |tick: u32, line: String| events.push((tick, line));

    // The office: 8 failures of 8 accounts and 42 successful sign-ins. This
    // stays below both login signals and is the benign part of the set.
    for n in 0..8u32 {
        at(
            n * 10,
            format!(
                "t={} ip=office role=login status=401 account=office{prefix}-{n}",
                n * 10
            ),
        );
    }
    for n in 0..42u32 {
        let t = 100 + n * 10;
        at(
            t,
            format!("t={t} ip=office role=login status=200 account=person{prefix}-{n}"),
        );
    }
    // A stuffer: 20 different accounts, one try every 2 seconds.
    for n in 0..20u32 {
        let t = n * 20;
        at(
            t,
            format!("t={t} ip=stuffer role=login status=401 account=victim{prefix}-{n}"),
        );
    }
    // A scanner: 25 paths that do not exist, one every 2 seconds.
    for n in 0..25u32 {
        let t = n * 20;
        at(
            t,
            format!("t={t} ip=scanner role=api status=404 path=/missing{prefix}-{n}"),
        );
    }
    events.sort_by_key(|(tick, _)| *tick);

    let mut out = String::new();
    out.push_str(
        "# A mixed campaign in one timeline: a quiet office with 8 typing errors,\n\
         # a stuffer with 20 accounts and a scanner with 25 missing paths. The\n\
         # office stays silent, the stuffer fires both login signals at its tenth\n\
         # failure, and the scanner fires enumeration at its twentieth answer.\n",
    );
    for (_, line) in events {
        out.push_str(&line);
        out.push('\n');
    }
    out
}
