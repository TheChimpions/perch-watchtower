//! Durations as people write them in a config and read them in an alert:
//! `"90s"`, `"15m"`, `"1h 30m"`, `"7d"`.
//!
//! This was the `humantime` crate until it was declared unmaintained
//! (RUSTSEC-2026-0542). The syntax is a compatibility contract: every deployed
//! `config.toml` is written in it, and an upgrade that read `"6h"` differently,
//! or refused it, would stop perch from starting. So it is kept here, small
//! enough to read in one sitting, and pinned by tests to what `humantime`
//! 2.4.0 accepted and printed.
//!
//! One deliberate difference: `humantime` skipped whitespace inside a number,
//! so `"1 0m"` meant ten minutes. Here that is an error.

use std::fmt;
use std::time::Duration;

/// As `humantime` had them: a month is 30.44 days and a year 365.25.
const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
const MONTH: u64 = 2_630_016;
const YEAR: u64 = 31_557_600;

const NANOS_PER_SEC: u64 = 1_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    /// A number was expected at this byte offset.
    NumberExpected(usize),
    /// A number with no unit after it.
    UnitNeeded(String),
    UnknownUnit(String),
    /// Too large, or a fraction that is not a whole number of the next unit
    /// down (`"0.3333h"` is not a whole number of seconds).
    OutOfRange,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "value was empty"),
            ParseError::NumberExpected(at) => write!(f, "expected number at {at}"),
            ParseError::UnitNeeded(n) => {
                write!(f, "time unit needed, for example {n}sec or {n}ms")
            }
            ParseError::UnknownUnit(u) => write!(
                f,
                "unknown time unit {u:?}, supported units: ns, us, ms, sec, min, hours, days, \
                 weeks, months, years (and few variations)"
            ),
            ParseError::OutOfRange => write!(
                f,
                "number is too large or cannot be represented without a lack of precision"
            ),
        }
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Copy)]
enum Unit {
    Nanos,
    Micros,
    Millis,
    /// A whole number of seconds per unit.
    Seconds(u64),
}

fn unit(s: &str) -> Option<Unit> {
    Some(match s {
        "nanos" | "nsec" | "ns" => Unit::Nanos,
        "usec" | "us" | "µs" => Unit::Micros,
        "millis" | "msec" | "ms" => Unit::Millis,
        "seconds" | "second" | "secs" | "sec" | "s" => Unit::Seconds(1),
        "minutes" | "minute" | "min" | "mins" | "m" => Unit::Seconds(MINUTE),
        "hours" | "hour" | "hr" | "hrs" | "h" => Unit::Seconds(HOUR),
        "days" | "day" | "d" => Unit::Seconds(DAY),
        "weeks" | "week" | "wk" | "wks" | "w" => Unit::Seconds(WEEK),
        "months" | "month" | "M" => Unit::Seconds(MONTH),
        "years" | "year" | "yr" | "yrs" | "y" => Unit::Seconds(YEAR),
        _ => return None,
    })
}

fn split_while(s: &str, f: impl Fn(char) -> bool) -> (&str, &str) {
    let end = s.find(|c| !f(c)).unwrap_or(s.len());
    s.split_at(end)
}

fn number(digits: &str) -> Result<u64, ParseError> {
    digits.bytes().try_fold(0u64, |n, b| {
        n.checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(b - b'0')))
            .ok_or(ParseError::OutOfRange)
    })
}

/// `numerator / denominator` of `per`, which must come out whole.
fn fraction(numerator: u64, denominator: u64, per: u64) -> Result<u64, ParseError> {
    let scaled = numerator.checked_mul(per).ok_or(ParseError::OutOfRange)?;
    if scaled % denominator != 0 {
        return Err(ParseError::OutOfRange);
    }
    Ok(scaled / denominator)
}

/// Add whole seconds and nanoseconds to the running total. The nanoseconds are
/// summed in a `u64` first, as `humantime` did, so the same absurd inputs are
/// refused.
fn add(total: Duration, secs: u64, nanos: u64) -> Result<Duration, ParseError> {
    let nanos = u64::from(total.subsec_nanos()).checked_add(nanos).ok_or(ParseError::OutOfRange)?;
    let secs = secs
        .checked_add(nanos / NANOS_PER_SEC)
        .and_then(|s| s.checked_add(total.as_secs()))
        .ok_or(ParseError::OutOfRange)?;
    Ok(Duration::new(secs, (nanos % NANOS_PER_SEC) as u32))
}

/// Parse one or more `<number><unit>` spans, added together: `"1h 30m"`,
/// `"1h30m"`, `"1.5h"`, `"90 min"`. A bare `"0"` is zero.
pub fn parse(s: &str) -> Result<Duration, ParseError> {
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let mut total = Duration::ZERO;
    let mut spans = 0;
    let mut rest = s;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let at = s.len() - rest.len();
        let (digits, after) = split_while(rest, |c| c.is_ascii_digit());
        if digits.is_empty() {
            return Err(ParseError::NumberExpected(at));
        }
        let whole = number(digits)?;

        let (frac, after) = match after.strip_prefix('.') {
            None => (None, after),
            Some(after) => {
                let (digits, after) = split_while(after, |c| c.is_ascii_digit());
                if digits.is_empty() {
                    return Err(ParseError::NumberExpected(s.len() - after.len()));
                }
                let denominator = u32::try_from(digits.len())
                    .ok()
                    .and_then(|n| 10u64.checked_pow(n))
                    .ok_or(ParseError::OutOfRange)?;
                (Some((number(digits)?, denominator)), after)
            }
        };

        let (name, after) = split_while(after.trim_start(), |c| c.is_ascii_alphabetic() || c == 'µ');
        if name.is_empty() {
            return Err(ParseError::UnitNeeded(whole.to_string()));
        }
        let unit = unit(name).ok_or_else(|| ParseError::UnknownUnit(name.to_string()))?;
        let times = |n: u64, per: u64| n.checked_mul(per).ok_or(ParseError::OutOfRange);

        let (secs, nanos) = match unit {
            Unit::Nanos => (0, whole),
            Unit::Micros => (0, times(whole, 1_000)?),
            Unit::Millis => (0, times(whole, 1_000_000)?),
            Unit::Seconds(per) => (times(whole, per)?, 0),
        };
        total = add(total, secs, nanos)?;

        if let Some((n, d)) = frac {
            let (secs, nanos) = match unit {
                Unit::Nanos => return Err(ParseError::OutOfRange),
                Unit::Micros => (0, fraction(n, d, 1_000)?),
                Unit::Millis => (0, fraction(n, d, 1_000_000)?),
                // Seconds and minutes may be split down to the nanosecond;
                // anything longer only into whole seconds.
                Unit::Seconds(per) if per <= MINUTE => (0, fraction(n, d, per * NANOS_PER_SEC)?),
                Unit::Seconds(per) => (fraction(n, d, per)?, 0),
            };
            total = add(total, secs, nanos)?;
        }
        spans += 1;
        rest = after;
    }
    if spans == 0 {
        return Err(ParseError::Empty);
    }
    Ok(total)
}

/// `"1h 30m"`, `"2days 3h"`, `"0s"`: the largest units first, nothing that is zero.
pub fn format(d: Duration) -> String {
    let secs = d.as_secs();
    let nanos = d.subsec_nanos();
    if secs == 0 && nanos == 0 {
        return "0s".into();
    }
    let in_year = secs % YEAR;
    let in_month = in_year % MONTH;
    let in_day = in_month % DAY;
    let plural = |n: u64, name: &str| format!("{n}{name}{}", if n > 1 { "s" } else { "" });
    let parts = [
        (secs / YEAR, plural(secs / YEAR, "year")),
        (in_year / MONTH, plural(in_year / MONTH, "month")),
        (in_month / DAY, plural(in_month / DAY, "day")),
        (in_day / HOUR, format!("{}h", in_day / HOUR)),
        (in_day % HOUR / MINUTE, format!("{}m", in_day % HOUR / MINUTE)),
        (in_day % MINUTE, format!("{}s", in_day % MINUTE)),
        (u64::from(nanos / 1_000_000), format!("{}ms", nanos / 1_000_000)),
        (u64::from(nanos / 1_000 % 1_000), format!("{}us", nanos / 1_000 % 1_000)),
        (u64::from(nanos % 1_000), format!("{}ns", nanos % 1_000)),
    ];
    parts
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(_, text)| text)
        .collect::<Vec<_>>()
        .join(" ")
}

/// For `#[serde(with = "crate::duration")]` on a `Duration` read from config.
pub fn deserialize<'de, D>(d: D) -> Result<Duration, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;

    impl serde::de::Visitor<'_> for V {
        type Value = Duration;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a duration")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Duration, E> {
            parse(v).map_err(|_| E::invalid_value(serde::de::Unexpected::Str(v), &self))
        }
    }

    d.deserialize_str(V)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Every duration in `config.example.toml`, the examples and the docs is
    /// one of these shapes.
    #[test]
    fn the_durations_configs_are_written_in() {
        for (text, want) in [
            ("0s", secs(0)),
            ("10s", secs(10)),
            ("60s", secs(60)),
            ("90s", secs(90)),
            ("3m", secs(180)),
            ("15m", secs(900)),
            ("1h", secs(3_600)),
            ("6h", secs(21_600)),
            ("24h", secs(86_400)),
            ("7d", secs(604_800)),
            ("500ms", Duration::from_millis(500)),
        ] {
            assert_eq!(parse(text), Ok(want), "{text}");
        }
    }

    /// The one number that needs no unit, and only written exactly so.
    #[test]
    fn a_bare_zero_is_zero() {
        assert_eq!(parse("0"), Ok(Duration::ZERO));
    }

    #[test]
    fn spans_add_up_with_or_without_spaces() {
        assert_eq!(parse("1h 30m"), Ok(secs(5_400)));
        assert_eq!(parse("1h30m"), Ok(secs(5_400)));
        assert_eq!(parse("  2h  "), Ok(secs(7_200)));
        assert_eq!(parse("90 min"), Ok(secs(5_400)));
        assert_eq!(parse("1day 2hours 3minutes 4seconds"), Ok(secs(93_784)));
        assert_eq!(parse("1m 1m"), Ok(secs(120)));
    }

    #[test]
    fn every_spelling_of_a_unit() {
        for (names, per) in [
            (&["seconds", "second", "secs", "sec", "s"][..], 1),
            (&["minutes", "minute", "min", "mins", "m"][..], 60),
            (&["hours", "hour", "hr", "hrs", "h"][..], 3_600),
            (&["days", "day", "d"][..], 86_400),
            (&["weeks", "week", "wk", "wks", "w"][..], 604_800),
            (&["months", "month", "M"][..], 2_630_016),
            (&["years", "year", "yr", "yrs", "y"][..], 31_557_600),
        ] {
            for name in names {
                assert_eq!(parse(&format!("2{name}")), Ok(secs(2 * per)), "{name}");
            }
        }
        for name in ["nanos", "nsec", "ns"] {
            assert_eq!(parse(&format!("7{name}")), Ok(Duration::from_nanos(7)), "{name}");
        }
        for name in ["usec", "us", "µs"] {
            assert_eq!(parse(&format!("7{name}")), Ok(Duration::from_micros(7)), "{name}");
        }
        for name in ["millis", "msec", "ms"] {
            assert_eq!(parse(&format!("7{name}")), Ok(Duration::from_millis(7)), "{name}");
        }
    }

    /// `m` is minutes and `M` is months. A config that says "5M" meant it.
    #[test]
    fn units_are_case_sensitive() {
        assert_eq!(parse("5m"), Ok(secs(300)));
        assert_eq!(parse("5M"), Ok(secs(5 * 2_630_016)));
        assert_eq!(parse("5H"), Err(ParseError::UnknownUnit("H".into())));
        assert_eq!(parse("5S"), Err(ParseError::UnknownUnit("S".into())));
    }

    #[test]
    fn fractions_that_come_out_whole() {
        assert_eq!(parse("1.5h"), Ok(secs(5_400)));
        assert_eq!(parse("0.5m"), Ok(secs(30)));
        assert_eq!(parse("2.5s"), Ok(Duration::from_millis(2_500)));
        assert_eq!(parse("0.25d"), Ok(secs(21_600)));
        assert_eq!(parse("1.5ms"), Ok(Duration::from_micros(1_500)));
        assert_eq!(parse("1.50h"), Ok(secs(5_400)));
        assert_eq!(parse("1.05m"), Ok(secs(63)));
    }

    #[test]
    fn fractions_that_do_not_are_refused_rather_than_rounded() {
        assert_eq!(parse("0.3333h"), Err(ParseError::OutOfRange));
        assert_eq!(parse("1.5ns"), Err(ParseError::OutOfRange));
        assert_eq!(parse("0.0001us"), Err(ParseError::OutOfRange));
    }

    /// The typos that must stop a config from loading, not be read as
    /// something else.
    #[test]
    fn what_is_not_a_duration() {
        assert_eq!(parse(""), Err(ParseError::Empty));
        assert_eq!(parse("   "), Err(ParseError::Empty));
        assert_eq!(parse("10"), Err(ParseError::UnitNeeded("10".into())));
        assert_eq!(parse("00"), Err(ParseError::UnitNeeded("0".into())));
        assert_eq!(parse(" 0"), Err(ParseError::UnitNeeded("0".into())));
        assert_eq!(parse("m"), Err(ParseError::NumberExpected(0)));
        assert_eq!(parse("ten minutes"), Err(ParseError::NumberExpected(0)));
        assert_eq!(parse("-5m"), Err(ParseError::NumberExpected(0)));
        assert_eq!(parse("5m,10s"), Err(ParseError::NumberExpected(2)));
        assert_eq!(parse("5 parsecs"), Err(ParseError::UnknownUnit("parsecs".into())));
        assert_eq!(parse("1.h"), Err(ParseError::NumberExpected(2)));
        assert_eq!(parse(".5h"), Err(ParseError::NumberExpected(0)));
        assert_eq!(parse("1h 30"), Err(ParseError::UnitNeeded("30".into())));
    }

    /// The one place this differs from `humantime`, which read it as 10m.
    #[test]
    fn a_space_inside_a_number_is_an_error() {
        assert_eq!(parse("1 0m"), Err(ParseError::UnitNeeded("1".into())));
    }

    #[test]
    fn numbers_too_large_are_errors_not_wraparound() {
        assert_eq!(parse("99999999999999999999s"), Err(ParseError::OutOfRange));
        assert_eq!(parse("999999999999999999y"), Err(ParseError::OutOfRange));
        assert_eq!(parse("18446744073709551615s 1s"), Err(ParseError::OutOfRange));
        assert_eq!(parse("18446744073709551615s"), Ok(secs(u64::MAX)));
        assert_eq!(parse("1ns 18446744073709551615ns"), Err(ParseError::OutOfRange));
        assert_eq!(parse("18446744073709551615s 1000ms"), Err(ParseError::OutOfRange));
    }

    /// What alerts and the status page print.
    #[test]
    fn it_prints_the_largest_units_first_and_skips_zeros() {
        for (d, want) in [
            (secs(0), "0s"),
            (secs(1), "1s"),
            (secs(59), "59s"),
            (secs(60), "1m"),
            (secs(90), "1m 30s"),
            (secs(900), "15m"),
            (secs(3_600), "1h"),
            (secs(5_400), "1h 30m"),
            (secs(3_601), "1h 1s"),
            (secs(21_600), "6h"),
            (secs(86_400), "1day"),
            (secs(2 * 86_400), "2days"),
            (secs(93_784), "1day 2h 3m 4s"),
            (secs(7 * 86_400), "7days"),
            (secs(2_630_016), "1month"),
            (secs(31 * 86_400), "1month 13h 26m 24s"),
            (secs(31_557_600), "1year"),
            (secs(2 * 31_557_600 + 2 * 2_630_016 + 86_400), "2years 2months 1day"),
            (Duration::from_millis(1_500), "1s 500ms"),
            (Duration::from_nanos(1_002_003), "1ms 2us 3ns"),
            (Duration::new(1, 1), "1s 1ns"),
        ] {
            assert_eq!(format(d), want);
        }
    }

    /// Whatever is printed can be read back, to the nanosecond.
    #[test]
    fn what_it_prints_it_can_read() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let d = Duration::new(x % (40 * YEAR), (x >> 32) as u32 % 1_000_000_000);
            assert_eq!(parse(&format(d)), Ok(d), "{}", format(d));
        }
    }

    #[derive(serde::Deserialize, Debug)]
    struct Section {
        #[serde(with = "crate::duration")]
        pending_for: Duration,
    }

    #[test]
    fn it_reads_a_duration_from_toml() {
        let s: Section = toml::from_str("pending_for = \"1h 30m\"").unwrap();
        assert_eq!(s.pending_for, secs(5_400));
    }

    /// The message an operator sees for a typo must name the value.
    #[test]
    fn a_bad_duration_in_toml_names_the_value() {
        let err = toml::from_str::<Section>("pending_for = \"5 parsecs\"").unwrap_err().to_string();
        assert!(err.contains("5 parsecs") && err.contains("expected a duration"), "{err}");
        let err = toml::from_str::<Section>("pending_for = 300").unwrap_err().to_string();
        assert!(err.contains("expected a duration"), "{err}");
    }
}
