//! Civil time without dependencies: UTC civil date, UK summer time, and the "Sat 2026-12-12 15:48 UK" stamp.

pub fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let wd = ((days.rem_euclid(7)) + 4) % 7; // 1970-01-01 was a Thursday
    (y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, wd as u32)
}

/// UK summer time: last Sunday of March 01:00 UTC to last Sunday of October 01:00 UTC.
pub fn uk_is_bst(secs: i64) -> bool {
    let (y, m, _, _, _, _) = civil(secs);
    if !(3..=10).contains(&m) {
        return false;
    }
    let last_sunday = |month: u32| -> i64 {
        // days from epoch of the last day of `month`, then step back to Sunday
        let mut d = days_from_civil(y, month + 1, 1) - 1;
        while ((d.rem_euclid(7)) + 4) % 7 != 0 {
            d -= 1;
        }
        d * 86_400 + 3600
    };
    secs >= last_sunday(3) && secs < last_sunday(10)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let (y, m) = if m > 12 { (y + 1, m - 12) } else { (y, m) };
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// "Sat 2026-12-12 15:48 UK" (UK local time, summer time aware).
pub fn uk_stamp(secs: i64) -> String {
    const WDS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let off = if crate::clock::uk_is_bst(secs) { 3600 } else { 0 };
    let (y, m, d, h, mi, wd) = crate::clock::civil(secs + off);
    format!("{} {y:04}-{m:02}-{d:02} {h:02}:{mi:02} UK", WDS[wd as usize])
}

#[cfg(test)]
mod tests {
    #[test]
    fn uk_stamp_winter_and_summer() {
        assert_eq!(super::uk_stamp(1_797_090_497), "Sat 2026-12-12 15:48 UK");
        assert_eq!(super::uk_stamp(1_783_000_000), "Thu 2026-07-02 14:46 UK");
    }
}
