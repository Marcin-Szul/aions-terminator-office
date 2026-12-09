
pub fn eval_expr(expr: &str) -> Result<i64, &'static str> {
    let clean: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let mut total: i64 = 0;
    let mut sign: i64 = 1;
    let mut idx = 0;
    let bytes = clean.as_bytes();
    while idx < bytes.len() {
        let mut prod: i64 = 1;
        let mut first_factor = true;
        loop {
            let mut val: i64 = 0;
            let mut has_digit = false;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                has_digit = true;
                val = val * 10 + (bytes[idx] - b'0') as i64;
                idx += 1;
            }
            if !has_digit { return Err("expected number"); }
            prod = if first_factor { val } else { prod * val };
            first_factor = false;
            if idx < bytes.len() && bytes[idx] == b'*' { idx += 1; } else { break; }
        }
        total += sign * prod;
        if idx < bytes.len() {
            match bytes[idx] {
                b'+' => { sign = 1; idx += 1; }
                b'-' => { sign = -1; idx += 1; }
                _ => return Err("unexpected operator"),
            }
        }
    }
    Ok(total)
}

#[test]
fn fixes_historic_r051_bugs() {
    assert_eq!(eval_expr("2 + 3 * 4"), Ok(14));
    assert_eq!(eval_expr("2 - 5"), Ok(-3));
    assert_eq!(eval_expr("10 - 2 * 3 + 4"), Ok(8));
}
