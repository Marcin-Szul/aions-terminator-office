pub fn evaluate_tool_call(
    remaining_micro_usd: i128,
    estimated_cost_micro_usd: i128,
    risk_tier: u8,
    human_approved: bool,
) -> Result<i128, &'static str> {
    if remaining_micro_usd < 0 || estimated_cost_micro_usd < 0 {
        return Err("ERR_NEGATIVE_AMOUNT");
    }

    if risk_tier > 3 {
        return Err("ERR_INVALID_RISK_TIER");
    }

    if risk_tier >= 2 && !human_approved {
        return Err("ERR_HUMAN_APPROVAL_REQUIRED");
    }

    match remaining_micro_usd.checked_sub(estimated_cost_micro_usd) {
        Some(new_remaining) if new_remaining >= 0 => Ok(new_remaining),
        _ => Err("ERR_BUDGET_EXCEEDED"),
    }
}
