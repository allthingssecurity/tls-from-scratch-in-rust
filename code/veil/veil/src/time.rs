//! Dates in certificates: seconds since 1970-01-01 00:00:00 UTC, read
//! from and written as RFC 5280's two forms, UTCTime `YYMMDDHHMMSSZ`
//! and GeneralizedTime `YYYYMMDDHHMMSSZ`.

use crate::der::{self, Tlv};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub i64);

/// Days from 1970-01-01 to a date (H. Hinnant, "chrono-Compatible
/// Low-Level Date Algorithms", days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The reverse: (year, month, day) of a day number.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

impl Time {
    /// The machine's clock.
    pub fn now() -> Time {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Time(since)
    }

    /// `20261209000000Z` (GeneralizedTime digits), as env.sh writes
    /// FIXED_NOW and veil's `--at` takes it.
    pub fn parse(text: &str) -> Option<Time> {
        let digits = text.strip_suffix('Z')?;
        if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n = |a: usize, b: usize| digits[a..b].parse::<i64>().unwrap();
        let (y, mo, d) = (n(0, 4), n(4, 6), n(6, 8));
        let (h, mi, s) = (n(8, 10), n(10, 12), n(12, 14));
        if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 {
            return None;
        }
        if mi > 59 || s > 59 {
            return None;
        }
        let days = days_from_civil(y, mo, d);
        Some(Time(days * 86400 + h * 3600 + mi * 60 + s))
    }

    /// RFC 5280 4.1.2.5.1: a UTCTime's YY of 50 or more is 19YY, below
    /// 50 it is 20YY.
    pub fn from_der(item: &Tlv) -> Result<Time, der::Error> {
        let text = std::str::from_utf8(item.value).unwrap_or("");
        let full = match (item.tag, text.len()) {
            (der::UTC_TIME, 13) => {
                let century = if text < "50" { "20" } else { "19" };
                format!("{century}{text}")
            }
            (der::GENERALIZED_TIME, 15) => text.to_string(),
            _ => String::new(),
        };
        Time::parse(&full).ok_or(der::Error {
            at: item.at,
            what: format!("not a certificate date: {text:?}"),
        })
    }

    /// RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime after.
    pub fn to_der(self) -> Vec<u8> {
        let digits = self.digits();
        if digits.as_str() < "20500101000000Z" {
            der::tlv(der::UTC_TIME, &digits.as_bytes()[2..])
        } else {
            der::tlv(der::GENERALIZED_TIME, digits.as_bytes())
        }
    }

    pub fn add_days(self, days: i64) -> Time {
        Time(self.0 + days * 86400)
    }

    /// `YYYYMMDDHHMMSSZ`.
    pub fn digits(self) -> String {
        let (y, m, d) = civil_from_days(self.0.div_euclid(86400));
        let s = self.0.rem_euclid(86400);
        let (hh, mm, ss) = (s / 3600, s / 60 % 60, s % 60);
        format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z")
    }
}

impl fmt::Display for Time {
    /// `2026-12-09 00:00:00 UTC`.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let t = self.digits();
        write!(
            f,
            "{}-{}-{} {}:{}:{} UTC",
            &t[0..4],
            &t[4..6],
            &t[6..8],
            &t[8..10],
            &t[10..12],
            &t[12..14]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(Time::parse("19700101000000Z"), Some(Time(0)));
        let t = Time::parse("20261209000000Z").unwrap();
        assert_eq!(t.0, 1_796_774_400); // date -u -d 2026-12-09 +%s
        assert_eq!(t.digits(), "20261209000000Z");
        assert_eq!(t.add_days(90).digits(), "20270309000000Z");
        assert_eq!(t.to_string(), "2026-12-09 00:00:00 UTC");
        assert_eq!(t.to_der()[..2], [der::UTC_TIME, 13]);
        let late = Time::parse("20500101000000Z").unwrap();
        assert_eq!(late.to_der()[..2], [der::GENERALIZED_TIME, 15]);
        // UTCTime 49 is 2049, 50 is 1950
        let item = |s: &'static [u8]| Tlv {
            tag: der::UTC_TIME,
            value: s,
            raw: s,
            at: 0,
        };
        let t49 = Time::from_der(&item(b"491231235959Z")).unwrap();
        assert_eq!(t49.digits(), "20491231235959Z");
        let t50 = Time::from_der(&item(b"500101000000Z")).unwrap();
        assert_eq!(t50.digits(), "19500101000000Z");
        assert!(Time::parse("20261309000000Z").is_none());
    }
}
